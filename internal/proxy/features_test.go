package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// clientHello returns the first flight of a TLS client for serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		_ = c.Handshake()
		a.Close()
	}()
	var out []byte
	buf := make([]byte, 64<<10)
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, err := b.Read(buf)
		out = append(out, buf[:n]...)
		// One record holds the whole hello here: stop once it is complete.
		if len(out) >= 5 && len(out) >= 5+int(out[3])<<8|int(out[4]) {
			return out
		}
		if err != nil {
			t.Fatalf("capturing ClientHello: %v", err)
		}
	}
}

func sniConfig(t *testing.T, def string) (*handoff.Config, int) {
	a, b, d := namedEcho(t, "a"), namedEcho(t, "b"), namedEcho(t, "d")
	port := freePort(t)
	cfg := baseConfig(d.Addr().String(), false)
	hc := cfg.Proxy.Backends[0].HealthCheck
	for _, x := range []struct {
		name string
		ln   net.Listener
	}{{"a", a}, {"b", b}} {
		cfg.Proxy.Backends = append(cfg.Proxy.Backends, handoff.Backend{Name: x.name, Balance: config.BalanceRoundRobin,
			Servers: []handoff.Server{{Name: "s", Address: x.ln.Addr().String()}}, HealthCheck: hc})
	}
	l := listener("tls", port)
	l.Backend = def
	l.Routes = []handoff.Route{{SNI: []string{"api.example.com"}, Backend: "a"}, {SNI: []string{"*.example.com"}, Backend: "b"}}
	cfg.Proxy.Listeners = []handoff.Listener{l}
	cfg.Proxy.Timeouts.ClientHello = handoff.Duration(300 * time.Millisecond)
	return cfg, port
}

// Routes pick the backend by the ClientHello's server name, and the
// server receives the client's bytes unchanged.
func TestSNIRoutes(t *testing.T) {
	cfg, port := sniConfig(t, "be")
	logs, _ := managerProxy(t, cfg)
	for _, tc := range []struct {
		first []byte
		want  string
	}{
		{clientHello(t, "API.example.com"), "a"},
		{clientHello(t, "www.example.com"), "b"},
		{clientHello(t, "example.com"), "d"},    // the bare suffix is not *.example.com
		{clientHello(t, ""), "d"},               // no SNI: the default backend
		{[]byte("GET / HTTP/1.0\r\n\r\n"), "d"}, // not TLS
		{nil, "d"},                              // server speaks first: routed after client_hello
	} {
		c := dial(t, port, nil)
		if len(tc.first) > 0 {
			if _, err := c.Write(tc.first); err != nil {
				t.Fatal(err)
			}
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != tc.want {
			t.Fatalf("%q...: backend %q (%v), want %s", tc.first[:min(8, len(tc.first))], line, err, tc.want)
		}
		echoed := make([]byte, len(tc.first))
		if _, err := io.ReadFull(r, echoed); err != nil || !bytes.Equal(echoed, tc.first) {
			t.Fatalf("server did not get the client's bytes unchanged: %v", err)
		}
		c.Close()
	}
	_ = logs
}

// Without a default backend, unmatched connections are closed (no_route).
func TestSNINoRoute(t *testing.T) {
	cfg, port := sniConfig(t, "")
	logs, _ := managerProxy(t, cfg)
	c := dial(t, port, nil)
	c.Write(clientHello(t, "other.test"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatalf("read %d bytes from an unrouted connection", n)
	}
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"verdict":"no_route"`) })
	c = dial(t, port, nil)
	c.Write(clientHello(t, "x.example.com"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != "b\n" {
		t.Fatalf("routed: %q %v", line, err)
	}
}

// per_client.max_connections closes a client's connections beyond it.
func TestPerClientLimit(t *testing.T) {
	e := namedEcho(t, "e")
	port := freePort(t)
	l := listener("web", port)
	l.PerClient = &handoff.PerClient{MaxConnections: 2}
	logs, _ := managerProxy(t, baseConfig(e.Addr().String(), false, l))
	read := func(c net.Conn) error {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := bufio.NewReader(c).ReadString('\n')
		return err
	}
	c1, c2 := dial(t, port, nil), dial(t, port, nil)
	if read(c1) != nil || read(c2) != nil {
		t.Fatal("first two connections not served")
	}
	c3 := dial(t, port, nil)
	if read(c3) == nil {
		t.Fatal("third connection served")
	}
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), `"verdict":"limited","reason":"per_client_connections"`)
	})
	c1.Close()
	waitFor(t, func() bool { return strings.Count(logs.String(), `"verdict":"allow"`) >= 1 })
	if c4 := dial(t, port, nil); read(c4) != nil {
		t.Fatal("connection after a release not served")
	}
}

// A server at max_connections queues new connections until a slot frees,
// for up to timeouts.queue.
func TestServerQueue(t *testing.T) {
	e := namedEcho(t, "e")
	port := freePort(t)
	cfg := baseConfig(e.Addr().String(), false, listener("web", port))
	cfg.Proxy.Backends[0].Servers[0].MaxConnections = 1
	cfg.Proxy.Timeouts.Queue = handoff.Duration(400 * time.Millisecond)
	logs, _ := managerProxy(t, cfg)
	read := func(c net.Conn, d time.Duration) error {
		c.SetReadDeadline(time.Now().Add(d))
		_, err := bufio.NewReader(c).ReadString('\n')
		return err
	}
	c1 := dial(t, port, nil)
	if err := read(c1, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	// Queued, then times out.
	c2 := dial(t, port, nil)
	if read(c2, 2*time.Second) == nil {
		t.Fatal("second connection served while the server was full")
	}
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"verdict":"no_server","reason":"queue_timeout"`) })
	// Queued, then served when the first ends.
	c3 := dial(t, port, nil)
	time.Sleep(100 * time.Millisecond)
	c1.Close()
	if err := read(c3, 2*time.Second); err != nil {
		t.Fatalf("queued connection not served after a slot freed: %v", err)
	}
}

// udpEcho answers every datagram with "name:" and the datagram; with
// header it expects (and strips) a PROXY v2 header on each.
func udpEcho(t *testing.T, name string, header bool) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			if header {
				src, k, ok := parseV2UDP4(b)
				if !ok {
					continue
				}
				b = append([]byte(src.String()+"|"), b[k:]...)
			}
			c.WriteToUDP(append([]byte(name+":"), b...), from)
		}
	}()
	return c
}

func udpConfig(t *testing.T, server string, sendProxy bool) (*handoff.Config, int) {
	port := freePort(t)
	l := listener("dns", port)
	l.Mode = handoff.ModeUDP
	cfg := baseConfig(server, sendProxy, l)
	cfg.Proxy.Timeouts.UDP = handoff.Duration(300 * time.Millisecond)
	return cfg, port
}

func udpRoundTrip(t *testing.T, c *net.UDPConn, msg string) string {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no reply to %q: %v", msg, err)
	}
	return string(buf[:n])
}

func dialUDP(t *testing.T, port int) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// UDP flows: each client gets its server's replies, and a flow ends after
// timeouts.udp without datagrams.
func TestUDPFlows(t *testing.T) {
	srv := udpEcho(t, "u", false)
	cfg, port := udpConfig(t, srv.LocalAddr().String(), false)
	logs, p := managerProxy(t, cfg)
	c1, c2 := dialUDP(t, port), dialUDP(t, port)
	for i := range 3 {
		if got := udpRoundTrip(t, c1, "one"); got != "u:one" {
			t.Fatalf("c1 round %d: %q", i, got)
		}
		if got := udpRoundTrip(t, c2, "two"); got != "u:two" {
			t.Fatalf("c2 round %d: %q", i, got)
		}
	}
	big := strings.Repeat("x", 60000)
	if got := udpRoundTrip(t, c1, big); got != "u:"+big {
		t.Fatalf("large datagram: %d bytes back", len(got))
	}
	if n := p.conns.len(); n != 2 {
		t.Errorf("flows: %d, want 2", n)
	}
	waitFor(t, func() bool { return p.conns.len() == 0 })
	// Events reach the log through the loops' log writer: wait for them.
	waitFor(t, func() bool {
		s := logs.String()
		return strings.Count(s, `"close":"idle_timeout"`) == 2 && strings.Contains(s, `"bytes_in":60009`)
	})
	// A new datagram after the idle timeout starts a new flow.
	if got := udpRoundTrip(t, c1, "again"); got != "u:again" {
		t.Fatalf("after idle: %q", got)
	}
}

// send_proxy_v2 on a UDP backend puts a PROXY v2 header (DGRAM) in front
// of every datagram.
func TestUDPSendProxy(t *testing.T) {
	srv := udpEcho(t, "u", true)
	cfg, port := udpConfig(t, srv.LocalAddr().String(), true)
	managerProxy(t, cfg)
	c := dialUDP(t, port)
	want := "u:" + c.LocalAddr().String() + "|hi"
	if got := udpRoundTrip(t, c, "hi"); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Denied clients' datagrams are dropped; revocation ends their flows.
func TestUDPDenyAndRevoke(t *testing.T) {
	srv := udpEcho(t, "u", false)
	cfg, port := udpConfig(t, srv.LocalAddr().String(), false)
	cfg.Proxy.Timeouts.UDP = handoff.Duration(time.Minute)
	logs, p := managerProxy(t, cfg)
	c := dialUDP(t, port)
	if got := udpRoundTrip(t, c, "hi"); got != "u:hi" {
		t.Fatalf("got %q", got)
	}
	// Deny 127.0.0.0/8: the flow is revoked and new datagrams dropped.
	cfg2 := *cfg
	cfg2.ManifestVersion = 2
	cfg2.Lists = map[string]handoff.List{"lo": list("127.0.0.0/8")}
	cfg2.Proxy.Listeners = []handoff.Listener{cfg.Proxy.Listeners[0]}
	cfg2.Proxy.Listeners[0].Deny = []string{"lo"}
	apply(t, p, &cfg2)
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"close":"revoked"`) })
	c.Write([]byte("hi"))
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 100)); err == nil {
		t.Fatalf("denied client got %d bytes", n)
	}
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"verdict":"deny"`) })
}

// parseV2UDP4 parses a PROXY v2 header for UDP over IPv4 (what the proxy
// sends for an IPv4 client): the source and the header length.
func parseV2UDP4(b []byte) (netip.AddrPort, int, bool) {
	v2, _ := proxyproto.AppendV2UDP(nil, netip.MustParseAddrPort("1.2.3.4:5"), netip.MustParseAddrPort("6.7.8.9:10"))
	if len(b) < len(v2) || !bytes.Equal(b[:12], v2[:12]) || b[12] != 0x21 || b[13] != 0x12 || b[14] != 0 || b[15] != 12 {
		return netip.AddrPort{}, 0, false
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), uint16(b[24])<<8|uint16(b[25]))
	return src, 28, true
}

func apply(t *testing.T, p *Proxy, cfg *handoff.Config) {
	t.Helper()
	raw, err := handoff.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := handoff.Decode(raw)
	if _, err := p.Apply(context.Background(), raw, dec, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
}
