package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// fakeConnector dials the first server of a backend directly.
type fakeConnector struct {
	mu       sync.Mutex
	backends map[string]handoff.Backend
	active   int
}

func (f *fakeConnector) Update(bs []handoff.Backend, _ handoff.Timeouts, _ time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backends = map[string]handoff.Backend{}
	for _, b := range bs {
		f.backends[b.Name] = b
	}
}

func (f *fakeConnector) Connect(ctx context.Context, backend string, _ netip.Addr, header []byte) (net.Conn, Upstream, func(), error) {
	f.mu.Lock()
	b, ok := f.backends[backend]
	f.mu.Unlock()
	if !ok || len(b.Servers) == 0 {
		return nil, Upstream{}, nil, ErrNoServer
	}
	var d net.Dialer
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", b.Servers[0].Address)
	if err != nil {
		return nil, Upstream{}, nil, err
	}
	if len(header) > 0 {
		if _, err := c.Write(header); err != nil {
			c.Close()
			return nil, Upstream{}, nil, err
		}
	}
	f.mu.Lock()
	f.active++
	f.mu.Unlock()
	return c, Upstream{Backend: backend, Server: b.Servers[0].Name, Addr: netip.MustParseAddrPort(c.RemoteAddr().String()),
		ConnectTime: time.Since(start)}, func() {
		f.mu.Lock()
		f.active--
		f.mu.Unlock()
	}, nil
}

// echoServer echoes each connection. With proxyHeader it first reads a
// PROXY v2 header and sends its source address as a line.
type echoServer struct {
	ln          net.Listener
	proxyHeader bool
	wg          sync.WaitGroup
}

func newEcho(t *testing.T, proxyHeader bool) *echoServer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echoServer{ln: ln, proxyHeader: proxyHeader}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				defer c.Close()
				if e.proxyHeader {
					buf := make([]byte, 0, proxyproto.MaxV2HeaderLen)
					for {
						h, n, err := proxyproto.Parse(buf)
						if err == nil {
							io.WriteString(c, h.Source.String()+"\n")
							break
						}
						if !errors.Is(err, proxyproto.ErrNeedMore) {
							return
						}
						if _, err := io.ReadFull(c, buf[len(buf):len(buf)+n]); err != nil {
							return
						}
						buf = buf[:len(buf)+n]
					}
				}
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); e.wg.Wait() })
	return e
}

func (e *echoServer) addr() string { return e.ln.Addr().String() }

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func baseConfig(backendAddr string, sendProxy bool, ls ...handoff.Listener) *handoff.Config {
	return &handoff.Config{
		Format: handoff.Format, ManifestVersion: 1, ManifestSHA256: strings.Repeat("0", 64),
		Local: handoff.Local{Revocation: true, LogConnections: handoff.LogAll, LogRate: 1000},
		Proxy: handoff.Proxy{
			Listeners: ls,
			Backends: []handoff.Backend{{Name: "be", Balance: config.BalanceRoundRobin, SendProxyV2: sendProxy,
				Servers:     []handoff.Server{{Name: "s1", Address: backendAddr}},
				HealthCheck: handoff.HealthCheck{Enabled: false, Interval: handoff.Duration(time.Second), Fall: 3, Rise: 2}}},
			Timeouts: handoff.Timeouts{Connect: handoff.Duration(time.Second), Client: handoff.Duration(10 * time.Second),
				Server: handoff.Duration(10 * time.Second), ProxyHeader: handoff.Duration(500 * time.Millisecond)},
			ResolveInterval: handoff.Duration(30 * time.Second),
		},
		Lists: map[string]handoff.List{},
	}
}

func listener(name string, port int) handoff.Listener {
	return handoff.Listener{Name: name, Address: "127.0.0.1", Port: port, Backend: "be",
		OnFailure: config.FailClosed, DropEstablished: true}
}

func list(prefixes ...string) handoff.List {
	var ps []netip.Prefix
	for _, s := range prefixes {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return handoff.ListFrom(lists.Normalize(ps))
}

// logBuf captures JSON log lines.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type harness struct {
	t    *testing.T
	p    *Proxy
	fc   *fakeConnector
	logs *logBuf
	now  time.Time
	nmu  sync.Mutex
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, fc: &fakeConnector{}, logs: &logBuf{}, now: time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)}
	h.p = New(Options{Log: slog.New(slog.NewJSONHandler(h.logs, nil)), Connector: h.fc,
		Now: h.clock, DrainTimeout: 200 * time.Millisecond})
	base := runtime.NumGoroutine()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		h.p.Shutdown(ctx)
		// No goroutine of the proxy may outlive Shutdown.
		deadline := time.Now().Add(2 * time.Second)
		for runtime.NumGoroutine() > base+2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := runtime.NumGoroutine(); n > base+2 {
			buf := make([]byte, 1<<16)
			t.Errorf("goroutines leaked: %d > %d\n%s", n, base, buf[:runtime.Stack(buf, true)])
		}
	})
	return h
}

func (h *harness) clock() time.Time { h.nmu.Lock(); defer h.nmu.Unlock(); return h.now }
func (h *harness) advance(d time.Duration) {
	h.nmu.Lock()
	h.now = h.now.Add(d)
	h.nmu.Unlock()
}

func (h *harness) apply(c *handoff.Config, ao ApplyOptions) error {
	h.t.Helper()
	raw, err := handoff.Encode(c)
	if err != nil {
		h.t.Fatal(err)
	}
	dec, err := handoff.Decode(raw)
	if err != nil {
		h.t.Fatal(err)
	}
	_, err = h.p.Apply(context.Background(), raw, dec, ao)
	return err
}

func dial(t *testing.T, port int, header []byte) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if header != nil {
		if _, err := c.Write(header); err != nil {
			t.Fatal(err)
		}
	}
	return c.(*net.TCPConn)
}

func itoa(n int) string { return strconv.Itoa(n) }

// roundTrip sends msg and expects it echoed (after an optional first line).
func roundTrip(t *testing.T, c net.Conn, msg string) error {
	t.Helper()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, msg); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return errors.New("echo mismatch: " + string(buf))
	}
	return nil
}

// closed reports whether the peer closed or reset c within d.
func closed(c net.Conn, d time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(d))
	defer c.SetReadDeadline(time.Time{})
	_, err := c.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, errTimeout(err))
}

func errTimeout(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	return errors.New("not a timeout")
}

func v2(src, dst string) []byte {
	b, err := proxyproto.AppendV2(nil, netip.MustParseAddrPort(src), netip.MustParseAddrPort(dst))
	if err != nil {
		panic(err)
	}
	return b
}

func TestForwardAndHalfClose(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("web", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	if err := roundTrip(t, c, "hello"); err != nil {
		t.Fatal(err)
	}
	// Half-close: the client stops sending, the echo still answers.
	big := strings.Repeat("x", 3<<20) // more than one copy round
	go func() { io.WriteString(c, big); c.CloseWrite() }()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || len(got) != len(big) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"close":"client_fin"`) })
	if !strings.Contains(h.logs.String(), `"bytes_in":3145733`) {
		t.Fatalf("bytes not counted:\n%s", h.logs.String())
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyHeaderListsAndSendProxy(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, true)
	port := freePort(t)
	l := listener("api", port)
	l.AcceptProxy = true
	l.Deny = []string{"abuse"}
	l.Allow = []string{"partners"}
	cfg := baseConfig(e.addr(), true, l)
	cfg.Lists["abuse"] = list("198.51.100.66/32")
	cfg.Lists["partners"] = list("198.51.100.0/24", "2001:db8::/32")
	if err := h.apply(cfg, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	dst := "10.0.0.1:443"
	// Allowed client: the backend sees the PROXY source.
	c := dial(t, port, v2("198.51.100.7:40000", dst))
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := r.ReadString('\n')
	if err != nil || line != "198.51.100.7:40000\n" {
		t.Fatalf("backend saw %q, %v", line, err)
	}
	// IPv6 client in the allow list.
	c6 := dial(t, port, v2("[2001:db8::9]:5000", "[2001:db8::1]:443"))
	c6.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := bufio.NewReader(c6).ReadString('\n'); err != nil || line != "[2001:db8::9]:5000\n" {
		t.Fatalf("v6: %q %v", line, err)
	}
	// Denied by the deny list, and not in the allow list.
	for _, src := range []string{"198.51.100.66:1", "203.0.113.5:1"} {
		d := dial(t, port, v2(src, dst))
		if !closed(d, 2*time.Second) {
			t.Fatalf("%s not refused", src)
		}
	}
	// No header, and a slow header, are refused.
	if !closed(dial(t, port, []byte("GET / HTTP/1.0\r\n\r\n")), 2*time.Second) {
		t.Fatal("garbage accepted")
	}
	slow := dial(t, port, v2("198.51.100.7:1", dst)[:10])
	if !closed(slow, 2*time.Second) {
		t.Fatal("incomplete header not timed out")
	}
	c.Close()
	c6.Close()
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"client":"198.51.100.7:40000"`) })
	logs := h.logs.String()
	for _, want := range []string{`"reason":"deny:abuse"`, `"reason":"not_in_allow"`, `"reason":"bad_signature"`,
		`"reason":"timeout"`, `"proxy_header":"v2"`, `"client":"198.51.100.7:40000"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s", want)
		}
	}
	// LOCAL header (NLB health check on the traffic port): the peer is the
	// client, which is not allowed here.
	if !closed(dial(t, port, proxyproto.AppendV2Local(nil)), 2*time.Second) {
		t.Fatal("LOCAL from a non-allowed peer accepted")
	}
}

func TestRevocation(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	l := listener("db", port)
	l.Deny = []string{"block"}
	cfg := baseConfig(e.addr(), false, l)
	cfg.Lists["block"] = list("192.0.2.0/24")
	if err := h.apply(cfg, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	if err := roundTrip(t, c, "a"); err != nil {
		t.Fatal(err)
	}
	// Rollback restore: no revocation.
	cfg2 := baseConfig(e.addr(), false, l)
	cfg2.Lists["block"] = list("192.0.2.0/24", "127.0.0.1/32")
	if err := h.apply(cfg2, ApplyOptions{NoRevoke: true}); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(t, c, "b"); err != nil {
		t.Fatalf("revoked on a restore: %v", err)
	}
	// max_kills below the candidates: skipped.
	cfg3 := baseConfig(e.addr(), false, l)
	cfg3.Proxy.Listeners[0].MaxKills = 1
	cfg3.Lists["block"] = list("192.0.2.0/24")
	if err := h.apply(cfg3, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c2 := dial(t, port, nil)
	if err := roundTrip(t, c2, "c"); err != nil {
		t.Fatal(err)
	}
	cfg4 := baseConfig(e.addr(), false, l)
	cfg4.Proxy.Listeners[0].MaxKills = 1
	cfg4.Lists["block"] = list("127.0.0.0/8")
	if err := h.apply(cfg4, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(t, c2, "d"); err != nil {
		t.Fatalf("revoked over max_kills: %v", err)
	}
	if !strings.Contains(h.logs.String(), "revocation skipped") {
		t.Fatal("skip not logged")
	}
	// Connections that stayed after a skipped revocation are not revoked
	// later by an unrelated change: only allowed → denied counts. A
	// real revocation: unblock, then block again without a kill limit.
	cfg5 := baseConfig(e.addr(), false, l)
	cfg5.Lists["block"] = list("192.0.2.0/24")
	if err := h.apply(cfg5, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	cfg6 := baseConfig(e.addr(), false, l)
	cfg6.Lists["block"] = list("127.0.0.1/32")
	if err := h.apply(cfg6, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if !closed(c2, 2*time.Second) || !closed(c, 2*time.Second) {
		t.Fatal("established connections not revoked")
	}
	// New connections are refused too.
	if !closed(dial(t, port, nil), 2*time.Second) {
		t.Fatal("denied client accepted")
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"close":"revoked"`) })
}

func TestStaleness(t *testing.T) {
	for _, tc := range []struct {
		onFailure, wantState string
		keepEstablished      bool
		acceptNew            bool
		allowFailOpen        bool
	}{
		{config.FailClosed, StateFailedClosed, false, false, false},
		{config.FailClosedNew, StateFailedClosedNew, true, false, false},
		{config.FailOpen, StateFailedClosed, false, false, false}, // fail-open not allowed locally
		{config.FailOpen, StateFailedOpen, true, true, true},
	} {
		t.Run(tc.wantState+"/"+tc.onFailure, func(t *testing.T) {
			h := newHarness(t)
			e := newEcho(t, false)
			port := freePort(t)
			l := listener("db", port)
			l.Allow = []string{"ok"}
			l.MaxStaleness = handoff.Duration(time.Hour)
			l.OnFailure = tc.onFailure
			cfg := baseConfig(e.addr(), false, l)
			cfg.Local.AllowFailOpen = tc.allowFailOpen
			cfg.Lists["ok"] = list("127.0.0.0/8")
			if err := h.apply(cfg, ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			h.p.SetFreshness(handoff.Freshness{StalenessReference: h.clock(), WrittenAt: h.clock()})
			c := dial(t, port, nil)
			if err := roundTrip(t, c, "a"); err != nil {
				t.Fatal(err)
			}
			// The agent stops writing freshness; time passes.
			h.advance(2 * time.Hour)
			h.p.CheckStates()
			if st := h.p.States()["db"]; st != tc.wantState {
				t.Fatalf("state %s, want %s", st, tc.wantState)
			}
			if gotClosed := closed(c, 500*time.Millisecond); gotClosed == tc.keepEstablished {
				t.Fatalf("established closed=%v, want keep=%v", gotClosed, tc.keepEstablished)
			}
			n := dial(t, port, nil)
			if accepted := roundTrip(t, n, "b") == nil; accepted != tc.acceptNew {
				t.Fatalf("new connection accepted=%v, want %v", accepted, tc.acceptNew)
			}
			// Recovery.
			h.p.SetFreshness(handoff.Freshness{StalenessReference: h.clock(), WrittenAt: h.clock()})
			if st := h.p.States()["db"]; st != StateEnforcing {
				t.Fatalf("not recovered: %s", st)
			}
			if err := roundTrip(t, dial(t, port, nil), "c"); err != nil {
				t.Fatalf("after recovery: %v", err)
			}
		})
	}
}

func TestBindFailureChangesNothing(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("a", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	bport := busy.Addr().(*net.TCPAddr).Port
	free := freePort(t)
	err = h.apply(baseConfig(e.addr(), false, listener("a", port), listener("b", free), listener("c", bport)), ApplyOptions{})
	if err == nil || !strings.Contains(err.Error(), "c (") {
		t.Fatalf("Apply = %v", err)
	}
	// The free port of the failed generation is not left bound.
	if ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", itoa(free))); err != nil {
		t.Fatalf("port of a failed generation still bound: %v", err)
	} else {
		ln.Close()
	}
	if err := roundTrip(t, dial(t, port, nil), "still"); err != nil {
		t.Fatal(err)
	}
}

func TestListenerRemovedDrains(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	pa, pb := freePort(t), freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("a", pa), listener("b", pb)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, pb, nil)
	if err := roundTrip(t, c, "x"); err != nil {
		t.Fatal(err)
	}
	if err := h.apply(baseConfig(e.addr(), false, listener("a", pa)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// Still served during the drain, closed after it (200ms).
	if err := roundTrip(t, c, "y"); err != nil {
		t.Fatalf("cut before the drain timeout: %v", err)
	}
	if !closed(c, 2*time.Second) {
		t.Fatal("not closed after the drain timeout")
	}
	if _, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(pb)), 200*time.Millisecond); err == nil {
		t.Fatal("removed listener still accepts")
	}
}

func TestListenerLimit(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	l := listener("a", port)
	l.MaxConnections = 1
	if err := h.apply(baseConfig(e.addr(), false, l), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c1 := dial(t, port, nil)
	if err := roundTrip(t, c1, "1"); err != nil {
		t.Fatal(err)
	}
	// The second connection completes the TCP handshake (kernel queue)
	// but is not served until the first ends.
	c2 := dial(t, port, nil)
	c2.SetDeadline(time.Now().Add(300 * time.Millisecond))
	io.WriteString(c2, "2")
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("served over the limit")
	}
	c1.Close()
	c2.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := io.ReadFull(c2, buf); err != nil || buf[0] != '2' {
		t.Fatalf("not served after a slot freed: %v", err)
	}
	if !strings.Contains(h.logs.String(), `"event":"proxy_limit"`) {
		t.Fatal("limit not logged")
	}
}

func TestIdleTimeout(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	cfg := baseConfig(e.addr(), false, listener("a", port))
	cfg.Proxy.Timeouts.Client = handoff.Duration(300 * time.Millisecond)
	cfg.Proxy.Timeouts.Server = handoff.Duration(300 * time.Millisecond)
	if err := h.apply(cfg, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	// Activity every 100ms keeps it open well past the timeout.
	for i := 0; i < 8; i++ {
		if err := roundTrip(t, c, "k"); err != nil {
			t.Fatalf("closed while active: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !closed(c, 2*time.Second) {
		t.Fatal("idle connection not closed")
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"close":"idle_timeout"`) })
}

func TestShutdownDrains(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("a", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	if err := roundTrip(t, c, "x"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { h.p.Shutdown(ctx); close(done) }()
	// Listener closed at once, connection served until the deadline.
	waitFor(t, func() bool {
		_, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), 100*time.Millisecond)
		return err != nil
	})
	if err := roundTrip(t, c, "y"); err != nil {
		t.Fatalf("cut before the drain deadline: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return")
	}
	if !closed(c, time.Second) {
		t.Fatal("connection open after Shutdown")
	}
	if h.p.Active() != 0 {
		t.Fatal("connections left in the table")
	}
}
