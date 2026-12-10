package backend

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// newRealEnv is newEnv with the real dialers (loopback servers), without loops.
func newRealEnv(t *testing.T) *env {
	t.Helper()
	e := &env{met: newFakeMetrics(), log: &logBuf{}, now: time.Now()}
	e.m = NewManager(Options{Log: slog.New(slog.NewJSONHandler(e.log, nil)), Now: func() time.Time { return e.now }, Metrics: e.met})
	e.m.noLoops = true
	t.Cleanup(e.m.Close)
	return e
}

// checkResult runs one check of backend b's first server and returns its error ("" if up).
func (e *env) checkResult(t *testing.T, hb handoff.Backend) string {
	t.Helper()
	hb.HealthCheck.Interval = handoff.Duration(300 * time.Millisecond)
	e.update(hb)
	s := e.server(t, hb.Name, hb.Servers[0].Name)
	e.check(t, s)
	st := e.m.Status()[0].Servers[0]
	if st.Up != (st.LastError == "") {
		t.Fatalf("status %+v", st)
	}
	// Reset for the next check: remove the backend.
	e.update()
	return st.LastError
}

// tcpServer serves each connection with fn on a loopback listener.
func tcpServer(t *testing.T, fn func(c net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				fn(c)
			}()
		}
	}()
	return ln.Addr().String()
}

func hexs(s string) string { return hex.EncodeToString([]byte(s)) }

func TestCheckTCPSendExpect(t *testing.T) {
	e := newRealEnv(t)
	addr := tcpServer(t, func(c net.Conn) {
		line, _ := bufio.NewReader(c).ReadString('\n')
		switch line {
		case "PING\n":
			c.Write([]byte("+PO"))
			time.Sleep(20 * time.Millisecond)
			c.Write([]byte("NG\r\n")) // split over two reads
		case "QUIET\n":
		}
	})
	hb := be("b", "roundrobin", true, addr)
	hb.HealthCheck.Send, hb.HealthCheck.Expect = hexs("PING\n"), hexs("PONG")
	if got := e.checkResult(t, hb); got != "" {
		t.Fatalf("PING: %s", got)
	}
	hb.HealthCheck.Send = hexs("QUIET\n")
	if got := e.checkResult(t, hb); !strings.Contains(got, "expected reply") {
		t.Fatalf("QUIET: %q", got)
	}
	// Send without expect: connect and write pass.
	hb.HealthCheck.Expect = ""
	if got := e.checkResult(t, hb); got != "" {
		t.Fatalf("send only: %s", got)
	}
	// Bad hex fails every check.
	hb.HealthCheck.Send = "zz"
	if got := e.checkResult(t, hb); !strings.Contains(got, "not hex") {
		t.Fatalf("bad hex: %q", got)
	}
}

func TestCheckPortOverride(t *testing.T) {
	e := newRealEnv(t)
	checkAddr := tcpServer(t, func(c net.Conn) {})
	_, port, _ := net.SplitHostPort(checkAddr)
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	hb := be("b", "roundrobin", true, deadAddr)
	if got := e.checkResult(t, hb); got == "" {
		t.Fatal("dead port passed")
	}
	hb.HealthCheck.Port = atoi(t, port)
	if got := e.checkResult(t, hb); got != "" {
		t.Fatalf("check port: %s", got)
	}
}

func atoi(t *testing.T, s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// httpServer answers checks with status and records the requests.
type httpRecorder struct {
	mu   sync.Mutex
	reqs []string
}

func (r *httpRecorder) handle(status string) func(c net.Conn) {
	return func(c net.Conn) {
		br := bufio.NewReader(c)
		var b strings.Builder
		for {
			l, err := br.ReadString('\n')
			b.WriteString(l)
			if err != nil || l == "\r\n" {
				break
			}
		}
		r.mu.Lock()
		r.reqs = append(r.reqs, b.String())
		r.mu.Unlock()
		c.Write([]byte("HTTP/1.1 " + status + "\r\nContent-Length: 0\r\n\r\n"))
	}
}

func (r *httpRecorder) last() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reqs) == 0 {
		return ""
	}
	return r.reqs[len(r.reqs)-1]
}

func TestCheckHTTP(t *testing.T) {
	e := newRealEnv(t)
	for _, c := range []struct {
		status string
		expect []int
		ok     bool
	}{
		{"200 OK", nil, true},
		{"302 Found", nil, true},
		{"404 Not Found", nil, false},
		{"503 Service Unavailable", nil, false},
		{"503 Service Unavailable", []int{503}, true},
		{"200 OK", []int{204}, false},
		{"204", []int{200, 204}, true}, // no reason phrase
	} {
		rec := &httpRecorder{}
		addr := tcpServer(t, rec.handle(c.status))
		hb := be("b", "roundrobin", true, addr)
		hb.HealthCheck.Type = "http"
		hb.HealthCheck.HTTP = &handoff.HTTPCheck{Path: "/healthz?x=1", ExpectStatus: c.expect}
		got := e.checkResult(t, hb)
		if (got == "") != c.ok {
			t.Errorf("%s expect %v: err %q", c.status, c.expect, got)
		}
		want := "GET /healthz?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: nfsync-proxy-check\r\nConnection: close\r\n\r\n"
		if r := rec.last(); r != want {
			t.Fatalf("request %q", r)
		}
	}
	// Garbage instead of a status line fails.
	addr := tcpServer(t, func(c net.Conn) { c.Write([]byte("SSH-2.0-OpenSSH\r\n")) })
	hb := be("b", "roundrobin", true, addr)
	hb.HealthCheck.Type = "http"
	if got := e.checkResult(t, hb); !strings.Contains(got, "bad status line") {
		t.Fatalf("garbage: %q", got)
	}
	// Default path "/", explicit Host, IPv6 literal in brackets.
	rec := &httpRecorder{}
	addr = tcpServer(t, rec.handle("200 OK"))
	hb = be("b", "roundrobin", true, addr)
	hb.HealthCheck.Type = "http"
	hb.HealthCheck.HTTP = &handoff.HTTPCheck{Host: "api.example"}
	if got := e.checkResult(t, hb); got != "" || !strings.HasPrefix(rec.last(), "GET / HTTP/1.1\r\nHost: api.example\r\n") {
		t.Fatalf("%q %q", got, rec.last())
	}
	if ln6, err := net.Listen("tcp", "[::1]:0"); err == nil {
		ln6.Close()
		rec := &httpRecorder{}
		ln, _ := net.Listen("tcp", "[::1]:0")
		t.Cleanup(func() { ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err == nil {
				rec.handle("200 OK")(c)
				c.Close()
			}
		}()
		hb := be("b", "roundrobin", true, ln.Addr().String())
		hb.HealthCheck.Type = "http"
		if got := e.checkResult(t, hb); got != "" || !strings.Contains(rec.last(), "Host: [::1]\r\n") {
			t.Fatalf("v6: %q %q", got, rec.last())
		}
	}
	// A DNS name is the default Host.
	k := (&server{hostname: "db.example", host: "db.example"}).checkKey(
		netip.MustParseAddrPort("10.0.0.1:80"), checkSpec{typ: "http", path: "/", tls: true})
	if k.spec.host != "db.example" || k.sni != "db.example" {
		t.Fatalf("key %+v", k)
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestCheckTLS(t *testing.T) {
	e := newRealEnv(t)
	cert := selfSigned(t)
	var mu sync.Mutex
	var sni, hdr []string
	serve := func(withProxy bool, handler func(c net.Conn)) string {
		return tcpServer(t, func(c net.Conn) {
			if withProxy {
				want := proxyproto.AppendV2Local(nil)
				got := make([]byte, len(want))
				if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
					return
				}
				mu.Lock()
				hdr = append(hdr, "ok")
				mu.Unlock()
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert},
				GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					mu.Lock()
					sni = append(sni, h.ServerName)
					mu.Unlock()
					return nil, nil
				}})
			if tc.Handshake() != nil {
				return
			}
			handler(tc)
		})
	}
	rec := &httpRecorder{}
	addr := serve(true, rec.handle("200 OK"))
	hb := be("b", "roundrobin", true, addr)
	hb.SendProxyV2 = true
	hb.HealthCheck.Type, hb.HealthCheck.TLS = "http", true
	hb.HealthCheck.HTTP = &handoff.HTTPCheck{Host: "api.example"}
	if got := e.checkResult(t, hb); got != "" {
		t.Fatalf("https: %s", got)
	}
	mu.Lock()
	if len(hdr) != 1 || len(sni) != 1 || sni[0] != "api.example" {
		t.Fatalf("PROXY header %v SNI %v", hdr, sni)
	}
	mu.Unlock()
	if !strings.Contains(rec.last(), "Host: api.example") {
		t.Fatalf("request %q", rec.last())
	}
	// tcp over TLS with send/expect.
	addr = serve(false, func(c net.Conn) {
		b := make([]byte, 4)
		io.ReadFull(c, b)
		if string(b) == "PING" {
			c.Write([]byte("PONG"))
		}
	})
	hb = be("b", "roundrobin", true, addr)
	hb.HealthCheck.TLS = true
	hb.HealthCheck.Send, hb.HealthCheck.Expect = hexs("PING"), hexs("PONG")
	if got := e.checkResult(t, hb); got != "" {
		t.Fatalf("tls tcp: %s", got)
	}
	// A plain server fails the TLS check.
	plain := tcpServer(t, func(c net.Conn) { c.Write([]byte("hello\r\n")) })
	hb = be("b", "roundrobin", true, plain)
	hb.HealthCheck.TLS = true
	if got := e.checkResult(t, hb); !strings.Contains(got, "TLS handshake") {
		t.Fatalf("plain: %q", got)
	}
}

func udpServer(t *testing.T, fn func(b []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := fn(append([]byte(nil), buf[:n]...)); r != nil {
				pc.WriteTo(r, a)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestCheckUDP(t *testing.T) {
	e := newRealEnv(t)
	var mu sync.Mutex
	var got [][]byte
	addr := udpServer(t, func(b []byte) []byte {
		mu.Lock()
		got = append(got, b)
		mu.Unlock()
		if bytes.HasSuffix(b, []byte("PING")) {
			return []byte("xxPONGxx")
		}
		if bytes.HasSuffix(b, []byte("ANY")) {
			return []byte("whatever")
		}
		return nil
	})
	hb := be("b", "roundrobin", true, addr)
	hb.HealthCheck.Type = "udp"
	hb.HealthCheck.Send, hb.HealthCheck.Expect = hexs("PING"), hexs("PONG")
	hb.SendProxyV2 = true
	if r := e.checkResult(t, hb); r != "" {
		t.Fatalf("udp: %s", r)
	}
	mu.Lock()
	if want := append(proxyproto.AppendV2Local(nil), "PING"...); len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("datagram %x", got)
	}
	mu.Unlock()
	// Any reply passes without expect; a wrong reply fails (at the timeout).
	hb.SendProxyV2 = false
	hb.HealthCheck.Send, hb.HealthCheck.Expect = hexs("ANY"), ""
	if r := e.checkResult(t, hb); r != "" {
		t.Fatalf("any reply: %s", r)
	}
	hb.HealthCheck.Expect = hexs("PONG")
	if r := e.checkResult(t, hb); !strings.Contains(r, "no reply") {
		t.Fatalf("wrong reply: %q", r)
	}
	// A closed port fails at once (ICMP port unreachable).
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	closed := pc.LocalAddr().String()
	pc.Close()
	hb = be("b", "roundrobin", true, closed)
	hb.HealthCheck.Type = "udp"
	hb.HealthCheck.Send = hexs("PING")
	start := time.Now()
	if r := e.checkResult(t, hb); !strings.Contains(r, "unreachable") || time.Since(start) > 200*time.Millisecond {
		t.Fatalf("closed port: %q after %v", r, time.Since(start))
	}
}

func TestCheckKeySharing(t *testing.T) {
	e := newEnv(t)
	mk := func(name string, f func(*handoff.HealthCheck)) handoff.Backend {
		b := be(name, "roundrobin", true, "10.0.0.1:80")
		f(&b.HealthCheck)
		return b
	}
	bs := []handoff.Backend{
		mk("a", func(*handoff.HealthCheck) {}),
		mk("b", func(h *handoff.HealthCheck) { h.Type = "tcp"; h.Fall = 9 }), // same probe as a
		mk("c", func(h *handoff.HealthCheck) { h.Type = "http" }),
		mk("d", func(h *handoff.HealthCheck) { h.Type = "http"; h.HTTP = &handoff.HTTPCheck{Path: "/"} }), // same as c
		mk("e", func(h *handoff.HealthCheck) { h.Type = "http"; h.HTTP = &handoff.HTTPCheck{Path: "/x"} }),
		mk("f", func(h *handoff.HealthCheck) { h.Type = "http"; h.TLS = true }),
		mk("g", func(h *handoff.HealthCheck) { h.Port = 81 }),
		mk("h", func(h *handoff.HealthCheck) { h.Send = hexs("x") }),
		mk("i", func(h *handoff.HealthCheck) { h.Type = "udp"; h.Send = hexs("x") }),
		mk("j", func(h *handoff.HealthCheck) { h.Type = "http"; h.HTTP = &handoff.HTTPCheck{ExpectStatus: []int{200}} }),
	}
	e.update(bs...)
	sub := func(b string) *checker { return e.server(t, b, "s1").sub }
	if sub("a") != sub("b") || sub("c") != sub("d") {
		t.Fatal("identical probes not shared")
	}
	seen := map[*checker]string{}
	for _, b := range []string{"a", "c", "e", "f", "g", "h", "i", "j"} {
		if o, dup := seen[sub(b)]; dup {
			t.Fatalf("%s shares a probe with %s", b, o)
		}
		seen[sub(b)] = b
	}
	if sub("g").key.addr.Port() != 81 {
		t.Fatal("check port not in key")
	}
	// Changing the check moves a carried-over server to the new probe, keeping its state.
	s := e.server(t, "a", "s1")
	bs[0].HealthCheck.Type = "http"
	e.update(bs...)
	if e.server(t, "a", "s1") != s || s.sub != sub("c") {
		t.Fatal("server not moved to the http probe")
	}
}
