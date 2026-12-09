// Command ithelper is a small static tool for the proxy-mode integration
// test (test/proxy/run.sh). It runs in minimal containers that have no
// nc, curl or socat.
//
//	ithelper echo -listen :9000 -id b1
//	    TCP server: answers every connection with "<id>\n" and closes it.
//	ithelper client -addr host:port [-timeout 2s] [-proxy-src ip:port]
//	    Connects (optionally sending a PROXY protocol v2 header claiming
//	    the given source), reads until EOF and prints one word:
//	    "ok <data>", "closed" (EOF without data) or "timeout"/"error ...".
//	ithelper loop -addr host:port -duration 8s [-interval 50ms]
//	    Connects repeatedly and prints "ok=N fail=M ids=b1,b2" (ids in
//	    order of first appearance).
//	ithelper get URL
//	    HTTP GET; prints the status code and the body.
package main

import (
	"bytes"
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
	case "client":
		err = client(args)
	case "loop":
		err = loop(args)
	case "get":
		err = get(args)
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
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "%s\n", *id)
		}()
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
func try(addr string, timeout time.Duration, proxySrc string) (string, error) {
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
	fs.Parse(args)
	out, err := try(*addr, *timeout, *proxySrc)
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
		out, err := try(*addr, 2*time.Second, "")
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

func get(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: ithelper get URL")
	}
	c := &http.Client{Timeout: 5 * time.Second}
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
