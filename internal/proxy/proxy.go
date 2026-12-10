// Package proxy is the runtime of the built-in TCP proxy (`nfsync proxy`),
// which replaces HAProxy in proxy mode. See docs/design/builtin-proxy.md.
//
// A Proxy serves one config at a time, held in an immutable snapshot that
// each new connection loads once. Apply builds the next snapshot next to
// the current one, binds new listener sockets before the swap (all or
// nothing), swaps, then closes the sockets of removed listeners and
// revokes established connections of clients that became denied.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy/clientlimit"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/ipset"
	"github.com/shadowdao/nfsync/internal/proxy/tlshello"
)

// Upstream is the server a connection was forwarded to.
type Upstream struct {
	Backend, Server string
	Addr            netip.AddrPort
	ConnectTime     time.Duration
}

// Connector chooses and dials backend servers (internal/proxy/backend).
type Connector interface {
	// Update installs the backends of a new config.
	Update(backends []handoff.Backend, t handoff.Timeouts, resolveInterval time.Duration)
	// Connect dials a server of backend for client and writes header
	// (may be nil) before returning. release is called once when the
	// connection ends.
	Connect(ctx context.Context, backend string, client netip.Addr, header []byte) (c net.Conn, u Upstream, release func(), err error)
}

// Options configure a Proxy.
type Options struct {
	Log       *slog.Logger
	Connector Connector
	// Now defaults to time.Now.
	Now func() time.Time
	// Listen opens a listening socket (default: net.ListenConfig).
	Listen func(ctx context.Context, network, addr string) (net.Listener, error)
	// ListenPacket opens a UDP listener's socket (default:
	// net.ListenConfig).
	ListenPacket func(ctx context.Context, network, addr string) (net.PacketConn, error)
	// DrainTimeout bounds how long connections of a removed listener, or
	// of the whole proxy on Shutdown, may continue. Default 120s.
	DrainTimeout time.Duration
	// MaxConnections is the global limit used when the config sets 0
	// (automatic). Default: DefaultMaxConnections().
	MaxConnections int
	// Metrics receives counters; may be nil.
	Metrics Metrics
}

// Metrics receives the proxy's counters (implemented by the metrics
// endpoint; tests may leave it nil).
type Metrics interface {
	Connection(listener, verdict string)
	Closed(listener string, bytesIn, bytesOut int64, d time.Duration)
	HeaderError(listener, reason string)
	Revoked(listener string, n int)
	RevocationSkipped(listener string)
	LimitReached(listener, scope string)
	Panic()
}

type nopMetrics struct{}

func (nopMetrics) Connection(string, string)                  {}
func (nopMetrics) Closed(string, int64, int64, time.Duration) {}
func (nopMetrics) HeaderError(string, string)                 {}
func (nopMetrics) Revoked(string, int)                        {}
func (nopMetrics) RevocationSkipped(string)                   {}
func (nopMetrics) LimitReached(string, string)                {}
func (nopMetrics) Panic()                                     {}

// snapshot is one applied config.
type snapshot struct {
	cfg  *handoff.Config
	hash string
	gen  uint64
	// policies and backends by listener name.
	policies map[string]*policy
	// byBind maps a bind key to the listener name.
	byBind   map[string]string
	backends map[string]handoff.Backend
	sets     map[string]*ipset.Set
	// maxConns is the effective global limit.
	maxConns int
}

// Proxy is the runtime.
type Proxy struct {
	o   Options
	log *slog.Logger
	m   Metrics

	applyMu sync.Mutex // serialises Apply, Shutdown and state checks
	snap    atomic.Pointer[snapshot]
	// sockets by bind key; owned by applyMu.
	sockets map[string]*socket
	// stalenessRef is the staleness reference (unix nanos; 0 unknown).
	stalenessRef atomic.Int64
	// states holds each listener's last state (applyMu).
	states map[string]string

	conns    connTable
	limiters sync.Map // listener name -> *limiter
	global   *limiter
	logs     *eventLimiter
	nextID   atomic.Uint64
	// ev runs the event loops: TCP listeners' when tcpEv (the default
	// engine), UDP listeners' always.
	ev        *evEngine
	tcpEv     bool
	clients   sync.Map // listener name -> *clientlimit.Table
	sweepOnce sync.Once
	wg        sync.WaitGroup // accept loops and connections
	closing   atomic.Bool
}

// New returns a Proxy with no config: it serves nothing until Apply.
func New(o Options) *Proxy {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Listen == nil {
		// KeepAlive -1: handle sets the proxy's own keepalive; Go's default
		// would cost four more setsockopt calls per connection.
		lc := net.ListenConfig{KeepAlive: -1}
		o.Listen = lc.Listen
	}
	if o.ListenPacket == nil {
		var lc net.ListenConfig
		o.ListenPacket = lc.ListenPacket
	}
	if o.DrainTimeout <= 0 {
		o.DrainTimeout = 120 * time.Second
	}
	if o.MaxConnections <= 0 {
		o.MaxConnections = DefaultMaxConnections()
	}
	m := o.Metrics
	if m == nil {
		m = nopMetrics{}
	}
	p := &Proxy{o: o, log: o.Log, m: m, sockets: map[string]*socket{}, states: map[string]string{}}
	p.conns.init()
	p.ev = &evEngine{p: p}
	p.tcpEv = proxyEngine == engineEvloop
	p.global = newLimiter(o.MaxConnections)
	p.logs = newEventLimiter(o.Now)
	return p
}

// ListenerResult is one listener's bind result.
type ListenerResult struct {
	Name  string
	Bound bool
	Err   error
}

// Hash returns the hash of the applied config ("" before the first).
func (p *Proxy) Hash() string {
	if s := p.snap.Load(); s != nil {
		return s.hash
	}
	return ""
}

// Config returns the applied config (nil before the first).
func (p *Proxy) Config() *handoff.Config {
	if s := p.snap.Load(); s != nil {
		return s.cfg
	}
	return nil
}

// clientTable returns the per-client limit table of a listener, or nil
// without per_client limits. Counts carry over config changes.
func (p *Proxy) clientTable(name string, pc *handoff.PerClient) *clientlimit.Table {
	if pc == nil {
		return nil
	}
	lim := clientlimit.Limits{MaxConns: pc.MaxConnections, MaxRate: pc.MaxRate, Period: pc.RatePeriod.D()}
	v, ok := p.clients.Load(name)
	if !ok {
		v, ok = p.clients.LoadOrStore(name, clientlimit.New(lim, maxTrackedClients))
		if !ok {
			p.sweepOnce.Do(func() { go p.sweepClients() })
		}
	}
	t := v.(*clientlimit.Table)
	if t.Limits() != lim {
		t.SetLimits(lim)
	}
	return t
}

// maxTrackedClients bounds each listener's per-client table (about 100
// bytes per client); beyond it new clients are not limited.
const maxTrackedClients = 1 << 20

// sweepClients forgets idle clients of the per-client tables.
func (p *Proxy) sweepClients() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for range t.C {
		if p.closing.Load() {
			return
		}
		now := time.Now().UnixNano()
		p.clients.Range(func(_, v any) bool {
			v.(*clientlimit.Table).Sweep(now)
			return true
		})
	}
}

// bindKey identifies a listener's socket: "10.0.0.1:443", "[::]:5432", and
// for UDP "udp/10.0.0.1:53". Upgrades hand sockets over by this key.
func bindKey(l handoff.Listener) string {
	k := net.JoinHostPort(l.Address, fmt.Sprint(l.Port))
	if l.Mode == handoff.ModeUDP {
		return "udp/" + k
	}
	return k
}

func hasUDP(cfg *handoff.Config) bool {
	for _, l := range cfg.Proxy.Listeners {
		if l.Mode == handoff.ModeUDP {
			return true
		}
	}
	return false
}

// bindTCP opens a TCP listener's socket.
func (p *Proxy) bindTCP(ctx context.Context, l handoff.Listener, k string) (*socket, error) {
	ln, err := p.o.Listen(ctx, network(l.Address), k)
	if err != nil {
		return nil, err
	}
	prepareListener(ln)
	s := &socket{key: k, ln: ln, fd: -1, done: make(chan struct{})}
	if p.tcpEv {
		if fd, ok := takeFD(ln); ok {
			s.fd, s.ev, s.ln = fd, p.ev, nil
		}
	}
	return s, nil
}

// bindUDP opens a UDP listener's socket, which the event loops serve
// whatever the TCP engine.
func (p *Proxy) bindUDP(ctx context.Context, l handoff.Listener, k string, loopsErr error) (*socket, error) {
	if loopsErr != nil {
		return nil, fmt.Errorf("UDP needs the event loops: %w", loopsErr)
	}
	pc, err := p.o.ListenPacket(ctx, "udp"+strings.TrimPrefix(network(l.Address), "tcp"), net.JoinHostPort(l.Address, fmt.Sprint(l.Port)))
	if err != nil {
		return nil, err
	}
	fd, ok := takeFD(pc)
	if !ok {
		pc.Close()
		return nil, errors.New("UDP socket has no descriptor")
	}
	return &socket{key: k, fd: fd, ev: p.ev, udp: true, done: make(chan struct{})}, nil
}

func network(addr string) string {
	a := netip.MustParseAddr(addr) // validated by handoff
	switch {
	case a.Is4():
		return "tcp4"
	case a.IsUnspecified(): // "::": dual stack
		return "tcp"
	default:
		return "tcp6"
	}
}

// ApplyOptions modify one Apply.
type ApplyOptions struct {
	// NoRevoke skips revocation (a rollback restore, D14).
	NoRevoke bool
}

// Apply makes the proxy serve cfg (raw is its config.json bytes, for the
// hash). It binds every new listener before anything changes; if one
// fails, nothing changes and the error lists the failures. Applying the
// config already in place is a no-op.
func (p *Proxy) Apply(ctx context.Context, raw []byte, cfg *handoff.Config, ao ApplyOptions) ([]ListenerResult, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.closing.Load() {
		return nil, errors.New("proxy is shutting down")
	}
	hash := handoff.Hash(raw)
	old := p.snap.Load()
	if old != nil && old.hash == hash {
		return p.resultsLocked(old), nil
	}
	next, err := p.build(cfg, hash, old)
	if err != nil {
		return nil, err
	}

	var loopsErr error
	if p.tcpEv || hasUDP(cfg) {
		if loopsErr = p.ev.start(); loopsErr != nil && p.tcpEv {
			p.log.Error("proxy event loops unavailable; using the goroutine engine", "err", loopsErr)
			p.tcpEv = false
		}
	}
	// Bind new sockets first.
	var fresh []*socket
	var results []ListenerResult
	var failed []string
	for _, l := range cfg.Proxy.Listeners {
		k := bindKey(l)
		if _, ok := p.sockets[k]; ok {
			results = append(results, ListenerResult{Name: l.Name, Bound: true})
			continue
		}
		var s *socket
		var err error
		if l.Mode == handoff.ModeUDP {
			s, err = p.bindUDP(ctx, l, k, loopsErr)
		} else {
			s, err = p.bindTCP(ctx, l, k)
		}
		if err != nil {
			results = append(results, ListenerResult{Name: l.Name, Err: err})
			failed = append(failed, fmt.Sprintf("%s (%s): %v", l.Name, k, err))
			continue
		}
		fresh = append(fresh, s)
		results = append(results, ListenerResult{Name: l.Name, Bound: true})
	}
	if len(failed) > 0 {
		for _, s := range fresh {
			s.close() // not yet in any loop
		}
		return results, fmt.Errorf("listeners not bound: %s", joinErrs(failed))
	}

	p.o.Connector.Update(cfg.Proxy.Backends, cfg.Proxy.Timeouts, cfg.Proxy.ResolveInterval.D())
	p.global.setMax(next.maxConns)
	p.snap.Store(next)
	for _, s := range fresh {
		p.sockets[s.key] = s
		if s.udp {
			_ = s.ev.addUDP(s) // started above
			continue
		}
		if s.fd >= 0 {
			_ = s.ev.addListener(s) // started above
			continue
		}
		p.wg.Add(1)
		go p.acceptLoop(s)
	}
	// Close sockets nobody uses any more; drain their connections.
	for k, s := range p.sockets {
		if _, ok := next.byBind[k]; !ok {
			delete(p.sockets, k)
			s.close()
		}
	}
	if old != nil {
		for name := range old.policies {
			if _, ok := next.policies[name]; !ok {
				p.drainListener(name)
			}
		}
	}
	p.log.Info("proxy config applied", events.Attr(evConfig), "result", "applied",
		"hash", hash[:12], "version", cfg.ManifestVersion, "listeners", len(cfg.Proxy.Listeners))

	now := p.o.Now()
	ref := p.ref()
	for name, pol := range next.policies {
		st := pol.state(ref, now)
		prevState, had := p.states[name]
		p.states[name] = st
		if had && prevState != st {
			p.logState(name, prevState, st)
		}
		if old == nil || ao.NoRevoke {
			continue
		}
		prev, ok := old.policies[name]
		if !ok {
			continue
		}
		if !had {
			prevState = st
		}
		if !prev.sameLists(pol) || prevState != st {
			p.revoke(name, prev, prevState, pol, st, now, "config")
		}
	}
	for name := range p.states {
		if _, ok := next.policies[name]; !ok {
			delete(p.states, name)
		}
	}
	return results, nil
}

func joinErrs(s []string) string {
	out := ""
	for i, e := range s {
		if i > 0 {
			out += "; "
		}
		out += e
	}
	return out
}

func (p *Proxy) resultsLocked(s *snapshot) []ListenerResult {
	var r []ListenerResult
	for _, l := range s.cfg.Proxy.Listeners {
		_, ok := p.sockets[bindKey(l)]
		r = append(r, ListenerResult{Name: l.Name, Bound: ok})
	}
	return r
}

// build compiles cfg into a snapshot. Unchanged lists keep their sets.
func (p *Proxy) build(cfg *handoff.Config, hash string, old *snapshot) (*snapshot, error) {
	sets := map[string]*ipset.Set{}
	for name, l := range cfg.Lists {
		if old != nil {
			if ol, ok := old.cfg.Lists[name]; ok && slices.EqualFunc(ol.Entries, l.Entries, sameEntry) {
				sets[name] = old.sets[name]
				continue
			}
		}
		sets[name] = ipset.Build(l.Lists())
	}
	s := &snapshot{cfg: cfg, hash: hash, policies: map[string]*policy{}, byBind: map[string]string{},
		backends: map[string]handoff.Backend{}, sets: sets}
	if old != nil {
		s.gen = old.gen + 1
	}
	for _, b := range cfg.Proxy.Backends {
		s.backends[b.Name] = b
	}
	for _, l := range cfg.Proxy.Listeners {
		pol := &policy{l: l, allowFailOpen: cfg.Local.AllowFailOpen}
		for _, n := range l.Deny {
			pol.deny = append(pol.deny, namedSet{n, sets[n]})
		}
		for _, n := range l.Allow {
			pol.allow = append(pol.allow, namedSet{n, sets[n]})
		}
		if len(l.Routes) > 0 {
			routes := make([]tlshello.Route, len(l.Routes))
			for i, r := range l.Routes {
				routes[i] = tlshello.Route{SNI: r.SNI, Backend: r.Backend}
			}
			r, err := tlshello.NewRouter(routes, l.Backend)
			if err != nil {
				return nil, fmt.Errorf("listener %s: %w", l.Name, err)
			}
			pol.router = r
		}
		s.policies[l.Name] = pol
		s.byBind[bindKey(l)] = l.Name
	}
	s.maxConns = cfg.Local.MaxConnections
	if s.maxConns <= 0 {
		s.maxConns = p.o.MaxConnections
	}
	return s, nil
}

func sameEntry(a, b handoff.Entry) bool {
	if a.Prefix != b.Prefix || (a.Expires == nil) != (b.Expires == nil) {
		return false
	}
	return a.Expires == nil || a.Expires.Equal(*b.Expires)
}

// SetFreshness records the staleness reference from freshness.json and
// re-evaluates listener states.
func (p *Proxy) SetFreshness(f handoff.Freshness) {
	p.stalenessRef.Store(f.StalenessReference.UnixNano())
	p.CheckStates()
}

func (p *Proxy) ref() time.Time {
	n := p.stalenessRef.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// CheckStates re-evaluates every listener's staleness state and revokes
// on transitions (called on each freshness update and by a ticker).
func (p *Proxy) CheckStates() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	s := p.snap.Load()
	if s == nil {
		return
	}
	now := p.o.Now()
	ref := p.ref()
	for name, pol := range s.policies {
		st := pol.state(ref, now)
		prev := p.states[name]
		if prev == "" || prev == st {
			p.states[name] = st
			continue
		}
		p.states[name] = st
		p.logState(name, prev, st)
		p.revoke(name, pol, prev, pol, st, now, "staleness")
	}
}

func (p *Proxy) logState(name, from, to string) {
	lvl := slog.LevelInfo
	if to != StateEnforcing {
		lvl = slog.LevelWarn
	}
	p.log.Log(context.Background(), lvl, "proxy listener state changed", events.Attr(evStale),
		"listener", name, "from", from, "to", to)
}

// States returns each listener's current state.
func (p *Proxy) States() map[string]string {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	out := make(map[string]string, len(p.states))
	for k, v := range p.states {
		out[k] = v
	}
	return out
}

// stateOf returns the listener's state for a new connection.
func (p *Proxy) stateOf(pol *policy, now time.Time) string {
	return pol.state(p.ref(), now)
}

// revoke closes established connections of listener name that were kept
// under (prev, prevState) and are not under (next, nextState).
func (p *Proxy) revoke(name string, prev *policy, prevState string, next *policy, nextState string, now time.Time, trigger string) {
	l := next.l
	if !p.revocationAllowed() || !l.DropEstablished {
		return
	}
	var victims []*conn
	p.conns.each(func(c *conn) {
		if c.listener != name {
			return
		}
		if prev.keeps(c.client, prevState, now) && !next.keeps(c.client, nextState, now) {
			victims = append(victims, c)
		}
	})
	if len(victims) == 0 {
		return
	}
	if l.MaxKills > 0 && len(victims) > l.MaxKills {
		p.m.RevocationSkipped(name)
		p.log.Warn("proxy revocation skipped: too many connections", events.Attr(evRevoke),
			"listener", name, "trigger", trigger, "candidates", len(victims), "max_kills", l.MaxKills)
		return
	}
	for _, c := range victims {
		c.abort(closeRevoked)
	}
	p.m.Revoked(name, len(victims))
	p.log.Info("proxy connections revoked", events.Attr(evRevoke), "listener", name,
		"trigger", trigger, "closed", len(victims))
}

func (p *Proxy) revocationAllowed() bool {
	s := p.snap.Load()
	return s != nil && s.cfg.Local.Revocation
}

// drainListener closes the connections of a removed listener after the
// drain timeout.
func (p *Proxy) drainListener(name string) {
	t := time.AfterFunc(p.o.DrainTimeout, func() {
		p.conns.each(func(c *conn) {
			if c.listener == name {
				c.abort(closeDrain)
			}
		})
	})
	_ = t
}

// Shutdown stops accepting, then waits for connections to finish until
// ctx is done, then closes the rest (close: drain). It returns when every
// goroutine of the proxy has ended.
func (p *Proxy) Shutdown(ctx context.Context) {
	p.applyMu.Lock()
	p.closing.Store(true)
	for k, s := range p.sockets {
		delete(p.sockets, k)
		s.close()
	}
	p.applyMu.Unlock()
	done := make(chan struct{})
	go func() { p.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		p.conns.each(func(c *conn) { c.abort(closeDrain) })
		<-done
	}
	if p.ev != nil {
		p.ev.stop()
	}
}

// ListenerFiles returns a duplicate of every listening socket, keyed by
// bind key ("127.0.0.1:443", "[::]:5432"), for a binary upgrade: the new
// process accepts from the same sockets, so the ports never close. The
// caller closes the files.
func (p *Proxy) ListenerFiles() (map[string]*os.File, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	out := map[string]*os.File{}
	for k, s := range p.sockets {
		var f *os.File
		var err error
		if s.fd >= 0 {
			f, err = dupFile(s.fd, k)
		} else if fl, ok := s.ln.(interface{ File() (*os.File, error) }); ok {
			f, err = fl.File()
		} else {
			continue
		}
		if err != nil {
			for _, f := range out {
				f.Close()
			}
			return nil, err
		}
		out[k] = f
	}
	return out, nil
}

// Active returns the number of open connections.
func (p *Proxy) Active() int { return p.conns.len() }

// ActiveByListener returns the open connections per listener.
func (p *Proxy) ActiveByListener() map[string]int {
	out := map[string]int{}
	p.conns.each(func(c *conn) { out[c.listener]++ })
	return out
}

// DefaultMaxConnections derives the automatic global connection limit from
// the soft RLIMIT_NOFILE: two descriptors per proxied connection, less 512
// for listeners, health checks, DNS and the status endpoint. 1024 if the
// limit cannot be read; at least 64.
func DefaultMaxConnections() int {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil || rl.Cur == 0 {
		return 1024
	}
	n := (int64(min(rl.Cur, 1<<30)) - 512) / 2
	return int(max(n, 64))
}

// prepareListener sets ln's accept backlog to the most the kernel allows
// and puts the client keepalive on it.
//
// Backlog: Go sizes it from /proc/sys/net/core/somaxconn and falls back to 128 when
// that file cannot be read, which is the case under nfsync-proxy.service
// (ProcSubset=pid hides /proc/sys). At 128 a burst of new connections
// overflows the accept queue: the load test (section 8.4) saw SYN cookies,
// connect timeouts and half-open connections at about 2000 connections/s.
// listen(2) on a listening socket only changes its backlog, and the kernel
// caps the value at the real net.core.somaxconn. Sockets inherited in an
// upgrade get the same treatment (it is idempotent).
//
// Keepalive: Linux copies SO_KEEPALIVE and the TCP_KEEP* values from the
// listener to every accepted socket, which saves four setsockopt calls per
// connection (socket.keepAlive checks that Go did not override them).
func prepareListener(ln net.Listener) {
	sc, ok := ln.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.Listen(int(fd), 1<<16-1)
		setKeepAlive(int(fd))
		// Inherited by accepted sockets too (Go sets it on those it accepts).
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
	})
}

// Client keepalive (design note section 4.1): idle 60 s, then 4 probes
// 15 s apart.
const (
	kaIdle     = 60
	kaInterval = 15
	kaCount    = 4
)

func setKeepAlive(fd int) {
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, kaIdle)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, kaInterval)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, kaCount)
}

// keepAlive gives an accepted connection the client keepalive. Accepted
// sockets inherit it from the listener unless Go's accept overwrote it,
// which it does for listeners created without KeepAlive: -1 (for example
// those net.FileListener makes from sockets inherited in an upgrade). The
// first connection on each socket tells which case applies.
func (s *socket) keepAlive(c *net.TCPConn) {
	if s.ka.Load() == kaInherited {
		return
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		if s.ka.Load() == kaUnknown {
			on, _ := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
			idle, _ := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
			intvl, _ := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL)
			cnt, _ := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT)
			if on == 1 && idle == kaIdle && intvl == kaInterval && cnt == kaCount {
				s.ka.Store(kaInherited)
				return
			}
			s.ka.Store(kaPerConn)
		}
		setKeepAlive(int(fd))
	})
}

// dupFile returns a duplicate of fd as a file named name.
func dupFile(fd int, name string) (*os.File, error) {
	nfd, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, 0)
	if e != 0 {
		return nil, os.NewSyscallError("fcntl", e)
	}
	return os.NewFile(nfd, name), nil
}
