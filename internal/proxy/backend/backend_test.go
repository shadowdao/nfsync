package backend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// fakeConn is a net.Conn that records writes.
type fakeConn struct {
	addr string
	mu   sync.Mutex
	buf  bytes.Buffer
	werr error
}

func (c *fakeConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *fakeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	return c.buf.Write(b)
}
func (c *fakeConn) Close() error                     { return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *fakeConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// fakeNet is a controllable dialer and resolver.
type fakeNet struct {
	mu       sync.Mutex
	dialErr  map[string]error // by "ip:port"
	writeErr map[string]error
	dials    []string
	conns    []*fakeConn
	dns      map[string][]netip.Addr
	dnsErr   map[string]error
}

func newFakeNet() *fakeNet {
	return &fakeNet{dialErr: map[string]error{}, writeErr: map[string]error{}, dns: map[string][]netip.Addr{}, dnsErr: map[string]error{}}
}

func (f *fakeNet) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dials = append(f.dials, addr)
	if err := f.dialErr[addr]; err != nil {
		return nil, err
	}
	c := &fakeConn{addr: addr, werr: f.writeErr[addr]}
	f.conns = append(f.conns, c)
	return c, nil
}

func (f *fakeNet) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.dnsErr[host]; err != nil {
		return nil, err
	}
	if a, ok := f.dns[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func (f *fakeNet) set(fn func()) { f.mu.Lock(); fn(); f.mu.Unlock() }

func (f *fakeNet) takeDials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.dials
	f.dials = nil
	return d
}

type fakeMetrics struct {
	mu        sync.Mutex
	checks    map[string]int // backend/server/result
	errs      map[string]int // backend/server/reason
	dnsErrs   map[string]int
	latency   int
	queued    map[string]int
	qtimeouts map[string]int
}

func newFakeMetrics() *fakeMetrics {
	return &fakeMetrics{checks: map[string]int{}, errs: map[string]int{}, dnsErrs: map[string]int{},
		queued: map[string]int{}, qtimeouts: map[string]int{}}
}
func (f *fakeMetrics) Queued(b string, n int) { f.mu.Lock(); f.queued[b] = n; f.mu.Unlock() }
func (f *fakeMetrics) QueueTimeout(b string)  { f.mu.Lock(); f.qtimeouts[b]++; f.mu.Unlock() }
func (f *fakeMetrics) get(m map[string]int, k string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return m[k]
}
func (f *fakeMetrics) HealthCheck(b, s, r string) {
	f.mu.Lock()
	f.checks[b+"/"+s+"/"+r]++
	f.mu.Unlock()
}
func (f *fakeMetrics) ConnectError(b, s, r string) {
	f.mu.Lock()
	f.errs[b+"/"+s+"/"+r]++
	f.mu.Unlock()
}
func (f *fakeMetrics) ConnectLatency(string, time.Duration) { f.mu.Lock(); f.latency++; f.mu.Unlock() }
func (f *fakeMetrics) DNSError(b, s string)                 { f.mu.Lock(); f.dnsErrs[b+"/"+s]++; f.mu.Unlock() }

// logBuf collects log records.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}
func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.buf.String() }

type env struct {
	m   *Manager
	net *fakeNet
	met *fakeMetrics
	log *logBuf
	now time.Time
}

// newEnv returns a manager without check and resolver loops (tests drive them).
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{net: newFakeNet(), met: newFakeMetrics(), log: &logBuf{}, now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	e.m = NewManager(Options{
		Log:     slog.New(slog.NewJSONHandler(e.log, nil)),
		Dial:    e.net.Dial,
		Resolve: e.net.Resolve,
		Now:     func() time.Time { return e.now },
		Metrics: e.met,
	})
	e.m.noLoops = true
	t.Cleanup(e.m.Close)
	return e
}

var timeouts = handoff.Timeouts{Connect: handoff.Duration(time.Second), Client: 1, Server: 1, ProxyHeader: 1}

func be(name, balance string, hc bool, servers ...string) handoff.Backend {
	b := handoff.Backend{Name: name, Balance: balance,
		HealthCheck: handoff.HealthCheck{Enabled: hc, Interval: handoff.Duration(2 * time.Second), Fall: 3, Rise: 2}}
	for i, s := range servers {
		b.Servers = append(b.Servers, handoff.Server{Name: fmt.Sprintf("s%d", i+1), Address: s})
	}
	return b
}

func (e *env) update(bs ...handoff.Backend) { e.m.Update(bs, timeouts, 30*time.Second) }

func (e *env) server(t *testing.T, backend, name string) *server {
	t.Helper()
	for _, s := range e.m.table.Load().backends[backend].servers {
		if s.id.server == name {
			return s
		}
	}
	t.Fatalf("no server %s/%s", backend, name)
	return nil
}

// check runs one health check round of server's checker.
func (e *env) check(t *testing.T, s *server) {
	t.Helper()
	e.m.mu.Lock()
	c := s.sub
	e.m.mu.Unlock()
	if c == nil {
		t.Fatalf("server %s has no checker", s.id.server)
	}
	e.m.checkOnce(c)
}

func (e *env) connect(t *testing.T, backend string, client netip.Addr) (ServerInfo, func()) {
	t.Helper()
	c, si, rel, err := e.m.Connect(context.Background(), backend, client, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	c.Close()
	return si, rel
}

var refused = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

func TestRoundRobin(t *testing.T) {
	e := newEnv(t)
	e.update(be("b", "roundrobin", false, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"))
	counts := map[string]int{}
	var prev string
	for range 300 {
		si, rel := e.connect(t, "b", netip.Addr{})
		rel()
		if si.Name == prev {
			t.Fatalf("roundrobin picked %s twice in a row", si.Name)
		}
		prev = si.Name
		counts[si.Name]++
		if si.Attempts != 1 || si.Backend != "b" {
			t.Fatalf("info %+v", si)
		}
	}
	for _, n := range []string{"s1", "s2", "s3"} {
		if counts[n] != 100 {
			t.Fatalf("counts %v", counts)
		}
	}
}

func TestLeastConn(t *testing.T) {
	e := newEnv(t)
	e.update(be("b", "leastconn", false, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"))
	var rels []func()
	// Hold 2 on s1 via skewing: open 3 (one each), then release s2 and s3's.
	held := map[string][]func(){}
	for range 9 {
		si, rel := e.connect(t, "b", netip.Addr{})
		held[si.Name] = append(held[si.Name], rel)
	}
	for n, rs := range held {
		if len(rs) != 3 {
			t.Fatalf("ties should round-robin evenly: %s has %d", n, len(rs))
		}
	}
	// Release two of s2's connections: the next two go to s2.
	held["s2"][0]()
	held["s2"][1]()
	held["s2"][1]() // double release is ignored
	for range 2 {
		si, rel := e.connect(t, "b", netip.Addr{})
		if si.Name != "s2" {
			t.Fatalf("leastconn picked %s, want s2", si.Name)
		}
		rels = append(rels, rel)
	}
	if got := e.server(t, "b", "s2").active.Load(); got != 3 {
		t.Fatalf("s2 active = %d, want 3", got)
	}
	// Now all have 3: the next 3 go to different servers.
	seen := map[string]bool{}
	for range 3 {
		si, rel := e.connect(t, "b", netip.Addr{})
		seen[si.Name] = true
		rels = append(rels, rel)
	}
	if len(seen) != 3 {
		t.Fatalf("tie-break not round-robin: %v", seen)
	}
	for _, st := range e.m.Status()[0].Servers {
		if st.Active != 4 {
			t.Fatalf("status active %+v", st)
		}
	}
	for _, r := range rels {
		r()
	}
}

func clients(n int) []netip.Addr {
	out := make([]netip.Addr, n)
	for i := range out {
		if i%2 == 0 {
			out[i] = netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		} else {
			out[i] = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)})
		}
	}
	return out
}

func TestSourceStability(t *testing.T) {
	e := newEnv(t)
	addrs := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"}
	e.update(be("b", "source", true, addrs...))
	cs := clients(10000)
	assign := func() map[netip.Addr]string {
		out := map[netip.Addr]string{}
		for _, c := range cs {
			si, rel := e.connect(t, "b", c)
			rel()
			out[c] = si.Name
		}
		return out
	}
	base := assign()
	counts := map[string]int{}
	for _, n := range base {
		counts[n]++
	}
	for _, n := range []string{"s1", "s2", "s3", "s4"} {
		if counts[n] < 2000 || counts[n] > 3000 {
			t.Fatalf("unbalanced: %v", counts)
		}
	}
	// Repeatable and independent of the process: a second manager agrees.
	e2 := newEnv(t)
	e2.update(be("b", "source", true, addrs...))
	for _, c := range cs[:500] {
		si, rel := e2.connect(t, "b", c)
		rel()
		if si.Name != base[c] {
			t.Fatalf("assignment of %s differs between managers", c)
		}
	}
	// Mapped IPv4 hashes like plain IPv4.
	if si, _ := e.connect(t, "b", netip.AddrFrom16(cs[0].As16())); si.Name != base[cs[0]] {
		t.Fatalf("v4-mapped client assigned differently")
	}

	// s3 goes down: only its clients move.
	s3 := e.server(t, "b", "s3")
	e.net.set(func() { e.net.dialErr["10.0.0.3:80"] = refused })
	e.check(t, s3)
	if s3.up.Load() {
		t.Fatal("s3 still up")
	}
	e.net.takeDials()
	down := assign()
	for c, n := range base {
		if n != "s3" && down[c] != n {
			t.Fatalf("client %s moved from %s to %s although only s3 went down", c, n, down[c])
		}
		if n == "s3" && down[c] == "s3" {
			t.Fatalf("client %s still on down server", c)
		}
	}
	// s3 back (rise 2): everyone returns.
	e.net.set(func() { delete(e.net.dialErr, "10.0.0.3:80") })
	e.check(t, s3)
	e.check(t, s3)
	if back := assign(); fmt.Sprint(back) != fmt.Sprint(base) {
		t.Fatal("assignments differ after s3 came back")
	}

	// Removing s2 from the config moves only its clients.
	// Keep the server names (be() would renumber them).
	b := be("b", "source", true)
	b.Servers = []handoff.Server{{Name: "s1", Address: addrs[0]}, {Name: "s3", Address: addrs[2]}, {Name: "s4", Address: addrs[3]}}
	e.update(b)
	removed := assign()
	for c, n := range base {
		if n != "s2" && removed[c] != n {
			t.Fatalf("client %s moved from %s to %s although only s2 was removed", c, n, removed[c])
		}
	}
}

func TestEligibility(t *testing.T) {
	e := newEnv(t)
	e.update(
		be("hc", "roundrobin", true, "10.0.0.1:80", "never.example:80", "10.0.0.3:80"),
		be("nohc", "roundrobin", false, "10.0.0.1:80"),
	)
	if st := e.m.Status()[0].Servers[1]; st.Eligible || st.Resolved != "" || st.DNSError == "" || !st.Up {
		t.Fatalf("never-resolved server: %+v", st)
	}
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	e.check(t, e.server(t, "hc", "s1"))
	for range 20 {
		if si, rel := e.connect(t, "hc", netip.Addr{}); si.Name != "s3" {
			t.Fatalf("picked ineligible %s", si.Name)
		} else {
			rel()
		}
	}
	// Checks disabled: always eligible, even with the same address failing checks elsewhere.
	if s := e.server(t, "nohc", "s1"); !s.eligible() || s.sub != nil {
		t.Fatal("server without checks must be eligible and unchecked")
	}
	// Connect failures fail over but do not change health.
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	if _, _, _, err := e.m.Connect(context.Background(), "nohc", netip.Addr{}, nil); err == nil || errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v", err)
	}
	if !e.server(t, "nohc", "s1").up.Load() {
		t.Fatal("connect error changed health")
	}
}

func TestNoServer(t *testing.T) {
	e := newEnv(t)
	e.update(be("b", "roundrobin", true, "10.0.0.1:80"), be("d", "leastconn", false, "nx.example:80"))
	if _, _, _, err := e.m.Connect(context.Background(), "unknown", netip.Addr{}, nil); !errors.Is(err, ErrNoServer) {
		t.Fatalf("unknown backend: %v", err)
	}
	if _, _, _, err := e.m.Connect(context.Background(), "d", netip.Addr{}, nil); !errors.Is(err, ErrNoServer) {
		t.Fatalf("unresolved: %v", err)
	}
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	e.check(t, e.server(t, "b", "s1"))
	e.net.takeDials()
	if _, _, _, err := e.m.Connect(context.Background(), "b", netip.Addr{}, nil); !errors.Is(err, ErrNoServer) {
		t.Fatalf("all down: %v", err)
	}
	if d := e.net.takeDials(); len(d) != 0 {
		t.Fatalf("ErrNoServer made attempts: %v", d)
	}
}

func TestRetries(t *testing.T) {
	e := newEnv(t)
	e.update(
		be("five", "roundrobin", false, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80", "10.0.0.5:80"),
		be("two", "source", false, "10.0.1.1:80", "10.0.1.2:80"),
		be("one", "leastconn", false, "10.0.2.1:80"),
	)
	e.net.set(func() {
		for _, a := range []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80", "10.0.0.5:80", "10.0.1.1:80", "10.0.1.2:80", "10.0.2.1:80"} {
			e.net.dialErr[a] = refused
		}
	})
	_, si, rel, err := e.m.Connect(context.Background(), "five", netip.Addr{}, nil)
	if err == nil || errors.Is(err, ErrNoServer) || rel != nil || si.Attempts != 3 {
		t.Fatalf("err=%v info=%+v", err, si)
	}
	d := e.net.takeDials()
	if len(d) != 3 || d[0] == d[1] || d[1] == d[2] || d[0] == d[2] {
		t.Fatalf("attempts %v", d)
	}
	_, si, _, _ = e.m.Connect(context.Background(), "two", netip.MustParseAddr("192.0.2.1"), nil)
	d = e.net.takeDials()
	if len(d) != 3 || d[0] == d[1] || si.Attempts != 3 {
		t.Fatalf("two servers: %v", d)
	}
	_, _, _, _ = e.m.Connect(context.Background(), "one", netip.Addr{}, nil)
	if d = e.net.takeDials(); len(d) != 3 || d[0] != "10.0.2.1:80" {
		t.Fatalf("one server: %v", d)
	}
	if e.met.errs["five/s1/refused"]+e.met.errs["five/s2/refused"]+e.met.errs["five/s3/refused"]+
		e.met.errs["five/s4/refused"]+e.met.errs["five/s5/refused"] != 3 {
		t.Fatalf("metrics %v", e.met.errs)
	}
	for _, st := range e.m.Status() {
		for _, s := range st.Servers {
			if s.Active != 0 {
				t.Fatalf("active leaked: %+v", s)
			}
		}
	}

	// Second attempt succeeds; header write failures count as header_write.
	e.net.set(func() {
		e.net.dialErr = map[string]error{"10.0.0.1:80": &net.OpError{Op: "dial", Err: context.DeadlineExceeded}}
		e.net.writeErr["10.0.0.3:80"] = errors.New("broken pipe")
	})
	clear(e.m.table.Load().backends["five"].cw)
	e.net.set(func() { e.net.writeErr["10.0.0.2:80"] = errors.New("broken pipe") })
	e.net.writeErr["10.0.0.3:80"] = nil
	c, si, rel, err := e.m.Connect(context.Background(), "five", netip.Addr{}, []byte("HDR"))
	// Smooth round robin from zero state with equal weights: s1, then s2 (first of s2..s5),
	// then s3.
	if err != nil || si.Name != "s3" || si.Attempts != 3 || si.Addr != netip.MustParseAddrPort("10.0.0.3:80") {
		t.Fatalf("err=%v info=%+v", err, si)
	}
	if got := c.(*fakeConn).buf.String(); got != "HDR" {
		t.Fatalf("header %q", got)
	}
	rel()
	if e.met.errs["five/s1/timeout"] != 1 || e.met.errs["five/s2/header_write"] != 1 || e.met.latency != 1 {
		t.Fatalf("metrics %v latency %d", e.met.errs, e.met.latency)
	}

	// Cancelled context stops at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.net.set(func() {
		for i := 1; i <= 5; i++ {
			e.net.dialErr[fmt.Sprintf("10.0.0.%d:80", i)] = context.Canceled
		}
	})
	e.net.takeDials()
	if _, _, _, err := e.m.Connect(ctx, "five", netip.Addr{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if d := e.net.takeDials(); len(d) != 1 {
		t.Fatalf("cancelled connect retried: %v", d)
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{refused, ReasonRefused},
		{&net.OpError{Err: syscall.EHOSTUNREACH}, ReasonUnreachable},
		{&net.OpError{Err: syscall.ENETUNREACH}, ReasonUnreachable},
		{context.DeadlineExceeded, ReasonTimeout},
		{errors.New("x"), ReasonOther},
	} {
		if got := classify(c.err); got != c.want {
			t.Errorf("classify(%v) = %s, want %s", c.err, got, c.want)
		}
	}
}

func TestFallRise(t *testing.T) {
	e := newEnv(t)
	e.update(be("b", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80"))
	s1, s2 := e.server(t, "b", "s1"), e.server(t, "b", "s2")
	if !s1.up.Load() || !s2.up.Load() {
		t.Fatal("initial state must be up")
	}
	fail := func(on bool) {
		e.net.set(func() {
			if on {
				e.net.dialErr["10.0.0.1:80"], e.net.dialErr["10.0.0.2:80"] = refused, refused
			} else {
				e.net.dialErr = map[string]error{}
			}
		})
	}
	// s1: never passed, one failure marks it down.
	fail(true)
	e.check(t, s1)
	if s1.up.Load() {
		t.Fatal("never-passed server must go down after one failure")
	}
	if !bytes.Contains([]byte(e.log.String()), []byte(`"event":"`+events.ProxyServerState+`"`)) ||
		!bytes.Contains([]byte(e.log.String()), []byte(`"state":"down","reason":"check_failed"`)) {
		t.Fatalf("no down event: %s", e.log.String())
	}
	// s2 passes once, then needs fall (3) failures.
	fail(false)
	e.check(t, s2)
	fail(true)
	for i := 1; i <= 3; i++ {
		e.check(t, s2)
		if got := s2.up.Load(); got != (i < 3) {
			t.Fatalf("after %d failures up=%v", i, got)
		}
	}
	// rise (2) successes bring it back.
	fail(false)
	e.check(t, s2)
	if s2.up.Load() {
		t.Fatal("up after one success with rise 2")
	}
	fail(true)
	e.check(t, s2) // interrupts the rise count
	fail(false)
	e.check(t, s2)
	if s2.up.Load() {
		t.Fatal("rise count not reset by a failure")
	}
	e.now = e.now.Add(time.Minute)
	e.check(t, s2)
	if !s2.up.Load() {
		t.Fatal("not up after rise successes")
	}
	st := e.m.Status()[0].Servers[1]
	if !st.Up || !st.LastChange.Equal(e.now) || st.LastError != "" {
		t.Fatalf("status %+v", st)
	}
	if e.met.checks["b/s2/ok"] != 4 || e.met.checks["b/s2/fail"] != 4 {
		t.Fatalf("check metrics %v", e.met.checks)
	}
	if !bytes.Contains([]byte(e.log.String()), []byte(`"state":"up","reason":"check_passed"`)) {
		t.Fatalf("no up event: %s", e.log.String())
	}
}

func TestCarryOver(t *testing.T) {
	e := newEnv(t)
	cfg := be("b", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80")
	e.update(cfg)
	e.net.set(func() {
		e.net.dialErr["10.0.0.1:80"], e.net.dialErr["10.0.0.2:80"], e.net.dialErr["10.0.0.3:80"] = refused, refused, refused
	})
	for _, n := range []string{"s1", "s2", "s3"} {
		e.check(t, e.server(t, "b", n))
	}
	e.net.set(func() { e.net.dialErr = map[string]error{} })
	old1 := e.server(t, "b", "s1")
	old1.active.Add(5)

	// Same identities, other settings changed: state kept. s2's address changes: fresh.
	// Balance changes do not matter.
	cfg2 := be("b", "leastconn", true, "10.0.0.1:80", "10.0.0.9:80", "10.0.0.3:80")
	cfg2.HealthCheck.Fall = 5
	e.update(cfg2)
	s1, s2, s3 := e.server(t, "b", "s1"), e.server(t, "b", "s2"), e.server(t, "b", "s3")
	if s1 != old1 || s1.up.Load() || s1.active.Load() != 5 || s1.hcConfig().fall != 5 {
		t.Fatal("s1 state not carried over")
	}
	if !s2.up.Load() || s2.passed {
		t.Fatal("s2 with a new address must start fresh")
	}
	if s3.up.Load() {
		t.Fatal("s3 state lost")
	}
	// send_proxy_v2 is part of the identity.
	cfg3 := cfg2
	cfg3.SendProxyV2 = true
	e.update(cfg3)
	if e.server(t, "b", "s1") == old1 || !e.server(t, "b", "s1").up.Load() {
		t.Fatal("send_proxy_v2 change must start fresh")
	}
	// Removed servers lose their checkers.
	e.update(be("other", "roundrobin", true, "10.0.5.1:80"))
	e.m.mu.Lock()
	n := len(e.m.checkers)
	e.m.mu.Unlock()
	if n != 1 || old1.sub != nil {
		t.Fatalf("checkers after removal: %d", n)
	}
	// Disabling checks drops the checker; re-enabling restarts health.
	e.net.set(func() { e.net.dialErr["10.0.5.1:80"] = refused })
	s := e.server(t, "other", "s1")
	e.check(t, s)
	e.update(be("other", "roundrobin", false, "10.0.5.1:80"))
	if s.sub != nil || !s.eligible() {
		t.Fatal("disabled checks: server must be unchecked and eligible")
	}
	e.update(be("other", "roundrobin", true, "10.0.5.1:80"))
	if s.sub == nil || !s.up.Load() || s.passed {
		t.Fatal("re-enabled checks must restart health")
	}
}

func TestCheckDedup(t *testing.T) {
	e := newEnv(t)
	a := be("a", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80")
	b := be("b", "roundrobin", true, "10.0.0.1:80")
	b.HealthCheck.Fall = 1
	c := be("c", "roundrobin", true, "10.0.0.1:80")
	c.SendProxyV2 = true
	e.update(a, b, c)
	e.m.mu.Lock()
	n := len(e.m.checkers)
	e.m.mu.Unlock()
	if n != 3 {
		t.Fatalf("checkers = %d, want 3", n)
	}
	sa, sb, sc := e.server(t, "a", "s1"), e.server(t, "b", "s1"), e.server(t, "c", "s1")
	if sa.sub != sb.sub || sa.sub == sc.sub {
		t.Fatal("dedup by (address, send_proxy_v2) wrong")
	}
	e.net.takeDials()
	e.check(t, sa)
	if d := e.net.takeDials(); len(d) != 1 {
		t.Fatalf("one probe expected, got %v", d)
	}
	if e.met.checks["a/s1/ok"] != 1 || e.met.checks["b/s1/ok"] != 1 {
		t.Fatalf("result not fanned out: %v", e.met.checks)
	}
	// Each server applies its own fall.
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	e.check(t, sa)
	if !sa.up.Load() || sb.up.Load() {
		t.Fatalf("fall per server: a=%v b=%v", sa.up.Load(), sb.up.Load())
	}
	// The probe uses the smallest interval of its servers.
	b.HealthCheck.Interval = handoff.Duration(500 * time.Millisecond)
	e.update(a, b, c)
	if iv, to, _ := e.m.checkParams(sa.sub); iv != 500*time.Millisecond || to != 500*time.Millisecond {
		t.Fatalf("interval %v timeout %v", iv, to)
	}
	if _, to, _ := e.m.checkParams(sc.sub); to != time.Second {
		t.Fatalf("timeout must be min(interval, connect): %v", to)
	}
}

func TestDNS(t *testing.T) {
	e := newEnv(t)
	e.net.set(func() {
		e.net.dns["db.example"] = []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.7"), netip.MustParseAddr("10.0.0.8")}
	})
	e.update(be("b", "roundrobin", true, "db.example:5432", "new.example:5432"))
	s := e.server(t, "b", "s1")
	if a := s.addr.Load(); a == nil || *a != netip.MustParseAddrPort("10.0.0.7:5432") {
		t.Fatalf("resolved %v (Update must wait for the first resolution and take the first address)", a)
	}
	if si, rel := e.connect(t, "b", netip.Addr{}); si.Addr.String() != "10.0.0.7:5432" {
		t.Fatalf("connected to %v", si.Addr)
	} else {
		rel()
	}
	nw := e.server(t, "b", "s2")
	if nw.eligible() || nw.sub != nil || e.met.dnsErrs["b/s2"] != 1 {
		t.Fatal("never-resolved server must be ineligible and unchecked")
	}

	// Failure keeps the last good address.
	e.net.set(func() { e.net.dnsErr["db.example"] = errors.New("SERVFAIL") })
	e.m.resolveOnce(context.Background(), s)
	if a := s.addr.Load(); a == nil || a.String() != "10.0.0.7:5432" || !s.eligible() {
		t.Fatal("last good address not kept")
	}
	if st := e.m.Status()[0].Servers[0]; st.DNSError == "" || st.Resolved != "10.0.0.7:5432" {
		t.Fatalf("status %+v", st)
	}

	// Server goes down, then the address changes: health restarts on the new address.
	e.net.set(func() { e.net.dialErr["10.0.0.7:5432"] = refused })
	e.check(t, s)
	if s.up.Load() {
		t.Fatal("not down")
	}
	oldSub := s.sub
	e.net.set(func() {
		delete(e.net.dnsErr, "db.example")
		e.net.dns["db.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.9")}
	})
	e.m.resolveOnce(context.Background(), s)
	if !s.up.Load() || s.passed || s.sub == oldSub || s.sub.key.addr.String() != "10.0.0.9:5432" {
		t.Fatal("address change must restart health on the new address")
	}
	if st := e.m.Status()[0].Servers[0]; st.DNSError != "" {
		t.Fatalf("dns error not cleared: %+v", st)
	}
	if !bytes.Contains([]byte(e.log.String()), []byte(`"reason":"address_changed"`)) {
		t.Fatal("no address_changed event")
	}
	e.m.mu.Lock()
	_, stale := e.m.checkers[oldSub.key]
	e.m.mu.Unlock()
	if stale {
		t.Fatal("old checker not stopped")
	}

	// The never-resolved server becomes eligible once resolved.
	e.net.set(func() { e.net.dns["new.example"] = []netip.Addr{netip.MustParseAddr("2001:db8::1")} })
	e.m.resolveOnce(context.Background(), nw)
	if !nw.eligible() || nw.sub == nil || nw.addr.Load().String() != "[2001:db8::1]:5432" {
		t.Fatal("late resolution not applied")
	}
}

func TestResolveLoop(t *testing.T) {
	f := newFakeNet()
	f.dns["db.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	m := NewManager(Options{Dial: f.Dial, Resolve: f.Resolve})
	defer m.Close()
	m.Update([]handoff.Backend{be("b", "roundrobin", false, "db.example:80")}, timeouts, 10*time.Millisecond)
	f.set(func() { f.dns["db.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.2")} })
	deadline := time.Now().Add(2 * time.Second)
	for m.Status()[0].Servers[0].Resolved != "10.0.0.2:80" {
		if time.Now().After(deadline) {
			t.Fatal("periodic resolution did not pick up the new address")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStateRestore(t *testing.T) {
	e := newEnv(t)
	e.net.set(func() { e.net.dns["db.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.7")} })
	cfg := []handoff.Backend{be("b", "roundrobin", true, "10.0.0.1:80", "db.example:80", "10.0.0.3:80")}
	e.update(cfg...)
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"], e.net.dialErr["10.0.0.7:80"] = refused, refused })
	e.check(t, e.server(t, "b", "s1"))
	e.check(t, e.server(t, "b", "s2"))
	e.net.set(func() { e.net.dialErr = map[string]error{} })
	e.check(t, e.server(t, "b", "s3"))
	b, err := e.m.State()
	if err != nil {
		t.Fatal(err)
	}
	want := e.m.Status()

	// New process: DNS now fails, so the restored address must be used.
	e2 := newEnv(t)
	e2.net.set(func() { e2.net.dnsErr["db.example"] = errors.New("timeout") })
	if err := e2.m.Restore(b); err != nil {
		t.Fatal(err)
	}
	e2.update(cfg...)
	got := e2.m.Status()
	for i := range want[0].Servers {
		w, g := want[0].Servers[i], got[0].Servers[i]
		if w.Up != g.Up || w.Resolved != g.Resolved || !w.LastChange.Equal(g.LastChange) || w.LastError != g.LastError {
			t.Fatalf("server %d: want %+v got %+v", i, w, g)
		}
	}
	if s3 := e2.server(t, "b", "s3"); !s3.passed {
		t.Fatal("passed flag not restored")
	}
	if e2.server(t, "b", "s2").sub == nil {
		t.Fatal("restored address not checked")
	}
	// Restore applies only to the next Update.
	e2.update(be("x", "roundrobin", true, "10.0.0.1:80"))
	if !e2.server(t, "x", "s1").up.Load() {
		t.Fatal("restored state leaked into a different identity")
	}

	// A changed identity starts fresh.
	e3 := newEnv(t)
	_ = e3.m.Restore(b)
	c2 := cfg[0]
	c2.SendProxyV2 = true
	e3.update(c2)
	if !e3.server(t, "b", "s1").up.Load() {
		t.Fatal("restore ignored identity")
	}

	for _, bad := range []string{`{`, `{"format":2,"servers":[]}`, `{"format":1,"servers":[{"resolved":"x"}]}`} {
		if err := e3.m.Restore([]byte(bad)); err == nil {
			t.Errorf("Restore(%s) accepted", bad)
		}
	}
}

// TestHealthCheckLoopback runs real check loops against loopback listeners and checks that a
// send_proxy_v2 backend receives a LOCAL header and nothing else.
func TestHealthCheckLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				b, _ := io.ReadAll(c)
				select {
				case got <- b:
				default:
				}
			}()
		}
	}()
	// A closed port for a failing server.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()

	logs := &logBuf{}
	m := NewManager(Options{Log: slog.New(slog.NewJSONHandler(logs, nil))})
	defer m.Close()
	b := be("b", "roundrobin", true, ln.Addr().String(), deadAddr)
	b.SendProxyV2 = true
	b.HealthCheck.Interval = handoff.Duration(20 * time.Millisecond)
	m.Update([]handoff.Backend{b}, timeouts, time.Minute)

	select {
	case data := <-got:
		if want := proxyproto.AppendV2Local(nil); !bytes.Equal(data, want) {
			t.Fatalf("check sent %x, want %x", data, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no health check arrived")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := m.Status()[0].Servers
		if !st[1].Up && st[0].Up {
			if st[1].LastError == "" {
				t.Fatal("no last_error")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dead server not marked down: %+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Connect over the real network writes the given header first.
	hdr, _ := proxyproto.AppendV2(nil, netip.MustParseAddrPort("192.0.2.1:1000"), netip.MustParseAddrPort("192.0.2.2:443"))
	for len(got) > 0 {
		<-got
	}
	c, si, rel, err := m.Connect(context.Background(), "b", netip.Addr{}, hdr)
	if err != nil || si.Name != "s1" {
		t.Fatalf("connect: %v %+v", err, si)
	}
	c.Write([]byte("hello"))
	c.Close()
	rel()
	deadline = time.Now().Add(2 * time.Second)
	for {
		select {
		case data := <-got:
			if bytes.Equal(data, append(hdr, "hello"...)) {
				return
			}
		case <-time.After(time.Until(deadline)):
			t.Fatal("proxied connection data not received")
		}
	}
}

func TestCloseStopsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	f := newFakeNet()
	f.dns["a.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	m := NewManager(Options{Dial: f.Dial, Resolve: f.Resolve})
	bs := []handoff.Backend{
		be("a", "roundrobin", true, "a.example:80", "10.0.0.2:80", "10.0.0.3:80"),
		be("b", "source", true, "10.0.0.2:80", "b.example:81"),
	}
	for i := range bs {
		bs[i].HealthCheck.Interval = handoff.Duration(5 * time.Millisecond)
	}
	m.Update(bs, timeouts, 5*time.Millisecond)
	if n := runtime.NumGoroutine(); n < before+5 {
		t.Fatalf("expected check and resolver goroutines, have %d (before %d)", n, before)
	}
	// Concurrent Connect and Update under -race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, _, rel, err := m.Connect(context.Background(), "a", netip.MustParseAddr("192.0.2.1"), nil); err == nil {
					c.Close()
					rel()
				}
				_ = m.Status()
			}
		}()
	}
	for i := range 20 {
		if i%2 == 0 {
			m.Update(bs[:1], timeouts, 5*time.Millisecond)
		} else {
			m.Update(bs, timeouts, 5*time.Millisecond)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := m.State(); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	m.Close()
	m.Update(bs, timeouts, time.Second) // no-op after Close
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutines leaked: %d > %d\n%s", runtime.NumGoroutine(), before, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(5 * time.Millisecond)
	}
}
