// Command ithelper is a small static tool for the proxy-mode integration
// test (test/proxy/run.sh). It runs in minimal containers that have no
// nc, curl or socat.
//
//	ithelper echo -listen :9000 -id b1 [-hold]
//	    TCP server: answers every connection with "<id>\n" and closes it;
//	    with -hold, it then echoes until the client closes.
//	ithelper hold -addr host:port -duration 5s [-proxy-src ip:port]
//	    Long-lived connection to a -hold backend: pings every 100ms and
//	    prints "open <id>" if it lasted, or "closed after <d>".
//	ithelper client -addr host:port [-timeout 2s] [-proxy-src ip:port]
//	    Connects (optionally sending a PROXY protocol v2 header claiming
//	    the given source), reads until EOF and prints one word:
//	    "ok <data>", "closed" (EOF without data) or "timeout"/"error ...".
//	ithelper loop -addr host:port -duration 8s [-interval 50ms]
//	    Connects repeatedly and prints "ok=N fail=M ids=b1,b2" (ids in
//	    order of first appearance).
//	ithelper get [-proxy-local] URL
//	    HTTP GET; prints the status code and the body. -proxy-local sends
//	    a PROXY v2 LOCAL header first, like an NLB health check.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ithelper echo|client|loop|get ...")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "echo":
		err = echo(args)
	case "udpecho":
		err = udpEcho(args)
	case "client":
		err = client(args)
	case "loop":
		err = loop(args)
	case "get":
		err = get(args)
	case "hold":
		err = hold(args)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ithelper:", err)
		os.Exit(1)
	}
}

func echo(args []string) error {
	fs := flag.NewFlagSet("echo", flag.ExitOnError)
	listen := fs.String("listen", ":9000", "listen address")
	id := fs.String("id", "backend", "identity to answer with")
	holdConn := fs.Bool("hold", false, "echo after the identity until the client closes")
	fs.Parse(args)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if *holdConn {
				fmt.Fprintf(c, "%s\n", *id)
				io.Copy(c, c)
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "%s\n", *id)
		}()
	}
}

// udpEcho answers every datagram with its identity.
func udpEcho(args []string) error {
	fs := flag.NewFlagSet("udpecho", flag.ExitOnError)
	listen := fs.String("listen", ":9002", "listen address")
	id := fs.String("id", "backend", "identity to answer with")
	fs.Parse(args)
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		return err
	}
	buf := make([]byte, 65536)
	for {
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		pc.WriteTo([]byte(*id+"\n"), from)
	}
}

// tryUDP sends one datagram and classifies the reply.
func tryUDP(addr string, timeout time.Duration) (string, error) {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte("ping")); err != nil {
		return "", err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "timeout", nil
		}
		if strings.Contains(err.Error(), "refused") {
			return "refused", nil
		}
		return "", err
	}
	return "ok " + strings.TrimSpace(string(buf[:n])), nil
}

// clientHello returns a TLS ClientHello for serverName.
func clientHello(serverName string) []byte {
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}).Handshake()
		a.Close()
	}()
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	var out []byte
	buf := make([]byte, 16384)
	for {
		n, err := b.Read(buf)
		out = append(out, buf[:n]...)
		if len(out) >= 5 && len(out) >= 5+(int(out[3])<<8|int(out[4])) || err != nil {
			return out
		}
	}
}

// proxyV2Header builds a PROXY protocol v2 header for a TCP connection
// from src to dst.
func proxyV2Header(src, dst netip.AddrPort) []byte {
	var b bytes.Buffer
	b.WriteString("\r\n\r\n\x00\r\nQUIT\n")
	b.WriteByte(0x21) // version 2, PROXY command
	if src.Addr().Is4() && dst.Addr().Is4() {
		b.WriteByte(0x11) // TCP over IPv4
		binary.Write(&b, binary.BigEndian, uint16(12))
		s, d := src.Addr().As4(), dst.Addr().As4()
		b.Write(s[:])
		b.Write(d[:])
	} else {
		b.WriteByte(0x21) // TCP over IPv6
		binary.Write(&b, binary.BigEndian, uint16(36))
		s, d := src.Addr().As16(), dst.Addr().As16()
		b.Write(s[:])
		b.Write(d[:])
	}
	binary.Write(&b, binary.BigEndian, src.Port())
	binary.Write(&b, binary.BigEndian, dst.Port())
	return b.Bytes()
}

// try makes one connection and classifies the outcome.
func try(addr string, timeout time.Duration, proxySrc, sni string) (string, error) {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "timeout", nil
		}
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if proxySrc != "" {
		src, err := netip.ParseAddrPort(proxySrc)
		if err != nil {
			return "", err
		}
		dst, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err != nil {
			return "", err
		}
		if _, err := c.Write(proxyV2Header(src, dst)); err != nil {
			return "", err
		}
	}
	if sni != "" {
		if _, err := c.Write(clientHello(sni)); err != nil {
			return "", err
		}
	}
	data, err := io.ReadAll(c)
	if s := strings.TrimSpace(string(data)); s != "" {
		return "ok " + s, nil
	}
	var ne net.Error
	switch {
	case err == nil, errors.Is(err, io.EOF):
		return "closed", nil
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout", nil
	case strings.Contains(err.Error(), "connection reset"):
		return "closed", nil
	}
	return "", err
}

func client(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	timeout := fs.Duration("timeout", 2*time.Second, "connect and read timeout")
	proxySrc := fs.String("proxy-src", "", "send a PROXY v2 header with this source ip:port")
	sni := fs.String("sni", "", "send a TLS ClientHello with this server name")
	udp := fs.Bool("udp", false, "send one UDP datagram instead")
	fs.Parse(args)
	var out string
	var err error
	if *udp {
		out, err = tryUDP(*addr, *timeout)
	} else {
		out, err = try(*addr, *timeout, *proxySrc, *sni)
	}
	if err != nil {
		fmt.Println("error", err)
		return nil
	}
	fmt.Println(out)
	return nil
}

func loop(args []string) error {
	fs := flag.NewFlagSet("loop", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	duration := fs.Duration("duration", 8*time.Second, "how long to loop")
	interval := fs.Duration("interval", 50*time.Millisecond, "pause between connections")
	fs.Parse(args)
	ok, fail := 0, 0
	var ids []string
	var fails []string
	end := time.Now().Add(*duration)
	for time.Now().Before(end) {
		out, err := try(*addr, 2*time.Second, "", "")
		if err == nil && strings.HasPrefix(out, "ok ") {
			ok++
			id := strings.TrimPrefix(out, "ok ")
			if len(ids) == 0 || ids[len(ids)-1] != id {
				ids = append(ids, id)
			}
		} else {
			fail++
			if err != nil {
				out = err.Error()
			}
			fails = append(fails, time.Now().Format("15:04:05.000")+" "+out)
		}
		time.Sleep(*interval)
	}
	fmt.Printf("ok=%d fail=%d ids=%s\n", ok, fail, strings.Join(ids, ","))
	for _, f := range fails {
		fmt.Println("failure:", f)
	}
	return nil
}

func hold(args []string) error {
	fs := flag.NewFlagSet("hold", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port")
	duration := fs.Duration("duration", 5*time.Second, "how long to keep the connection")
	proxySrc := fs.String("proxy-src", "", "send a PROXY v2 header with this source ip:port")
	fs.Parse(args)
	c, err := net.DialTimeout("tcp", *addr, 2*time.Second)
	if err != nil {
		fmt.Println("error", err)
		return nil
	}
	defer c.Close()
	if *proxySrc != "" {
		src, err := netip.ParseAddrPort(*proxySrc)
		if err != nil {
			return err
		}
		dst, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		c.Write(proxyV2Header(src, dst))
	}
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line := make([]byte, 0, 64)
	buf := make([]byte, 1)
	for {
		if _, err := c.Read(buf); err != nil {
			fmt.Println("closed after", time.Since(start).Round(10*time.Millisecond))
			return nil
		}
		if buf[0] == '\n' {
			break
		}
		line = append(line, buf[0])
	}
	for time.Since(start) < *duration {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte("p")); err != nil {
			fmt.Println("closed after", time.Since(start).Round(10*time.Millisecond))
			return nil
		}
		if _, err := io.ReadFull(c, buf); err != nil {
			fmt.Println("closed after", time.Since(start).Round(10*time.Millisecond))
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("open", string(line))
	return nil
}

// localHeader is a PROXY v2 LOCAL header, as an NLB health check sends.
var localHeader = []byte("\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00")

func get(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	local := fs.Bool("proxy-local", false, "send a PROXY v2 LOCAL header first")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: ithelper get [-proxy-local] URL")
	}
	args = fs.Args()
	tr := &http.Transport{}
	if *local {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err == nil {
				_, err = c.Write(localHeader)
			}
			return c, err
		}
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	resp, err := c.Get(args[0])
	if err != nil {
		fmt.Println("000", err)
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d\n%s", resp.StatusCode, body)
	return nil
}
