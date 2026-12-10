// Package backend manages the built-in proxy's backend servers: balancing, connect attempts,
// health checks and DNS resolution. It implements sections 2.4, 2.5 and 2.7 of
// docs/design/builtin-proxy.md, the proxy_server_state event of section 3.7 and the health and
// DNS state handed over on a binary upgrade (section 5.3).
//
// # Choices where the design note is silent
//
//   - Retries: an attempt prefers eligible servers not yet tried by this connection. Once every
//     eligible server has been tried, further attempts (up to 3 in all) go to eligible servers
//     again, so a backend with one server gets 3 attempts.
//   - Shared health checks: servers with the same (resolved address, send_proxy_v2) share one
//     probe. The probe runs at the smallest interval of its servers, with the smallest timeout;
//     each server applies its own fall and rise to the shared results.
//   - DNS: every name-based server resolves on its own schedule (no sharing between servers).
//     A server that has never resolved is ineligible and has no health check. A resolved address
//     is unmapped (a v4-mapped IPv6 answer becomes IPv4).
//   - Turning health checks on or off for a carried-over server restarts its health state (up,
//     never passed); turning them off brings a down server up at once.
//   - Source hashing keys servers by name, so a server's DNS address change does not move its
//     clients.
//   - ConnectTime is the duration of the successful attempt (dial plus header write), the same
//     value reported to Metrics.ConnectLatency.
package backend

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// ErrNoServer is returned by Connect when no server of the backend is eligible.
var ErrNoServer = errors.New("no eligible server")

// MaxAttempts is the number of connect attempts per client connection.
const MaxAttempts = 3

// ResolveTimeout bounds one DNS lookup.
const ResolveTimeout = 5 * time.Second

// Connect error reasons (Metrics.ConnectError).
const (
	ReasonRefused     = "refused"
	ReasonTimeout     = "timeout"
	ReasonUnreachable = "unreachable"
	ReasonHeaderWrite = "header_write"
	ReasonOther       = "other"
)

// Health check results (Metrics.HealthCheck).
const (
	CheckOK   = "ok"
	CheckFail = "fail"
)

// Server states and reasons in proxy_server_state events.
const (
	StateUp   = "up"
	StateDown = "down"

	ReasonCheckFailed    = "check_failed"
	ReasonCheckPassed    = "check_passed"
	ReasonAddressChanged = "address_changed"
	ReasonChecksEnabled  = "checks_enabled"
	ReasonChecksDisabled = "checks_disabled"
)

// Options configure a Manager. Zero values mean real implementations.
type Options struct {
	Log *slog.Logger
	// Dial opens a TCP connection (tests substitute a fake). Default: net.Dialer.DialContext.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve looks up a host (default: net.DefaultResolver.LookupNetIP with network "ip").
	// Each call is bounded by ResolveTimeout.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Now     func() time.Time
	Metrics Metrics // may be nil
}

// Metrics receives counters (the core implements it; nil is allowed).
type Metrics interface {
	HealthCheck(backend, server, result string)  // result CheckOK / CheckFail
	ConnectError(backend, server, reason string) // reason Reason*
	ConnectLatency(backend string, d time.Duration)
	DNSError(backend, server string)
}

type noMetrics struct{}

func (noMetrics) HealthCheck(string, string, string)   {}
func (noMetrics) ConnectError(string, string, string)  {}
func (noMetrics) ConnectLatency(string, time.Duration) {}
func (noMetrics) DNSError(string, string)              {}

// ServerInfo describes the server Connect used (or tried last, on error).
type ServerInfo struct {
	Backend     string
	Name        string
	Addr        netip.AddrPort
	Attempts    int
	ConnectTime time.Duration
}

// BackendStatus is one backend in Status.
type BackendStatus struct {
	Name    string         `json:"name"`
	Balance string         `json:"balance"`
	Servers []ServerStatus `json:"servers"`
}

// ServerStatus is one server in Status.
type ServerStatus struct {
	Name string `json:"name"`
	// Address is the configured "host:port".
	Address string `json:"address"`
	// Resolved is the address connections go to; empty while never resolved.
	Resolved string `json:"resolved,omitempty"`
	// HealthCheck reports whether health checks are enabled.
	HealthCheck bool `json:"health_check"`
	// Up is the health state (always true with checks disabled).
	Up bool `json:"up"`
	// Eligible is Up and resolved: the server receives new connections.
	Eligible bool  `json:"eligible"`
	Active   int64 `json:"active_connections"`
	// LastError is the last failed health check's error, cleared by a passing check.
	LastError string `json:"last_error,omitempty"`
	// LastChange is when the health state last changed (or the server was added).
	LastChange time.Time `json:"last_change"`
	// DNSError is the last resolution error, cleared by a successful resolution.
	DNSError string `json:"dns_error,omitempty"`
}

// Manager owns the backends of the current config.
type Manager struct {
	log  *slog.Logger
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// connect dials a server for a client connection, bounded by timeout.
	connect func(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (net.Conn, error)
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	now     func() time.Time
	metrics Metrics

	// noLoops disables check and resolver goroutines (tests drive them by hand).
	noLoops bool

	table           atomic.Pointer[table]
	dialInjected    bool         // Options.Dial set: Dialing unusable
	connectTimeout  atomic.Int64 // time.Duration
	resolveInterval atomic.Int64 // time.Duration

	updateMu sync.Mutex // serialises Update

	mu       sync.Mutex // guards the fields below and the subscription fields of servers
	closed   bool
	servers  map[identity]*server
	checkers map[checkKey]*checker
	restored map[identity]savedServer

	wg sync.WaitGroup
}

type table struct {
	backends map[string]*backend
	order    []*backend
}

type backend struct {
	name    string
	balance string
	servers []*server
	rr      atomic.Uint64
}

type identity struct {
	backend, server, address string
	sendProxy                bool
}

type checkKey struct {
	addr      netip.AddrPort
	sendProxy bool
}

type hcConfig struct {
	enabled    bool
	interval   time.Duration
	fall, rise int
}

type server struct {
	id       identity
	host     string // empty for an IP literal
	port     uint16
	nameHash uint64

	active atomic.Int64
	up     atomic.Bool                    // health state
	addr   atomic.Pointer[netip.AddrPort] // nil while never resolved

	// Guarded by Manager.mu.
	installed bool
	sub       *checker
	stopDNS   chan struct{}

	mu         sync.Mutex // guards the fields below
	hc         hcConfig
	passed     bool // passed at least one check since the state (re)started
	fails      int
	rises      int
	lastChange time.Time
	lastErr    string
	dnsErr     string
}

func (s *server) eligible() bool { return s.up.Load() && s.addr.Load() != nil }

func (s *server) hcConfig() hcConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hc
}

type checker struct {
	key  checkKey
	subs map[*server]struct{}
	stop chan struct{}
}

// NewManager returns a Manager without backends.
func NewManager(o Options) *Manager {
	m := &Manager{
		log:      o.Log,
		dial:     o.Dial,
		resolve:  o.Resolve,
		now:      o.Now,
		metrics:  o.Metrics,
		servers:  map[identity]*server{},
		checkers: map[checkKey]*checker{},
	}
	if m.log == nil {
		m.log = slog.New(slog.DiscardHandler)
	}
	if m.dial == nil {
		d := net.Dialer{KeepAlive: -1}
		m.dial = d.DialContext
		// The hot path skips address parsing and the dialer's context:
		// at 10k+ connections/s both showed in the profile (section 8.4).
		// No TCP keepalive towards servers, as in HAProxy without srvtcpka
		// (what 0.2.0 rendered): the server timeout ends dead connections,
		// and four setsockopt calls per connection are saved.
		m.connect = func(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout, KeepAlive: -1}
			c, err := d.DialTCP(ctx, "tcp", netip.AddrPort{}, ap)
			if err != nil {
				return nil, err // not a nil *TCPConn in an interface
			}
			return c, nil
		}
	} else {
		m.dialInjected = true
		m.connect = func(ctx context.Context, ap netip.AddrPort, timeout time.Duration) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return m.dial(ctx, "tcp", ap.String())
		}
	}
	if m.resolve == nil {
		m.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if m.now == nil {
		m.now = time.Now
	}
	if m.metrics == nil {
		m.metrics = noMetrics{}
	}
	m.table.Store(&table{backends: map[string]*backend{}})
	m.connectTimeout.Store(int64(5 * time.Second))
	m.resolveInterval.Store(int64(30 * time.Second))
	return m
}

// Update installs the backends of a new config. Server state (health, resolved address, active
// connection counts) carries over for servers whose identity (backend name, server name,
// address string, send_proxy_v2) is unchanged; new servers start up but unproven (section 2.5);
// removed servers stop their checks and resolvers. It is safe to call concurrently with
// Connect. It returns after the first resolution attempt of new DNS names has completed or
// failed (each bounded by ResolveTimeout). State given to Restore is used for new servers of
// matching identity and dropped afterwards.
func (m *Manager) Update(backends []handoff.Backend, t handoff.Timeouts, resolveInterval time.Duration) {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()

	if t.Connect > 0 {
		m.connectTimeout.Store(int64(t.Connect.D()))
	}
	if resolveInterval > 0 {
		m.resolveInterval.Store(int64(resolveInterval))
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	existing := m.servers
	restored := m.restored
	m.restored = nil
	m.mu.Unlock()

	now := m.now()
	nt := &table{backends: make(map[string]*backend, len(backends))}
	all := map[identity]*server{}
	var fresh []*server
	for _, hb := range backends {
		b := &backend{name: hb.Name, balance: hb.Balance}
		hc := hcConfig{
			enabled:  hb.HealthCheck.Enabled,
			interval: hb.HealthCheck.Interval.D(),
			fall:     max(hb.HealthCheck.Fall, 1),
			rise:     max(hb.HealthCheck.Rise, 1),
		}
		if hc.interval <= 0 {
			hc.interval = 2 * time.Second
		}
		for _, hs := range hb.Servers {
			id := identity{backend: hb.Name, server: hs.Name, address: hs.Address, sendProxy: hb.SendProxyV2}
			if _, dup := all[id]; dup {
				continue // Validate rejects duplicates; be defensive.
			}
			s, ok := existing[id]
			if ok {
				s.mu.Lock()
				switch {
				case hc.enabled && !s.hc.enabled:
					m.resetHealthLocked(s, now, ReasonChecksEnabled)
				case !hc.enabled && s.hc.enabled:
					// Without checks a server is always up (section 2.5).
					m.resetHealthLocked(s, now, ReasonChecksDisabled)
				}
				s.hc = hc
				s.mu.Unlock()
			} else {
				var err error
				s, err = newServer(id, hc, now)
				if err != nil {
					m.log.Error("backend server address unusable", "backend", hb.Name, "server", hs.Name, "address", hs.Address, "err", err)
					continue
				}
				if st, ok := restored[id]; ok {
					s.restore(st)
				}
				fresh = append(fresh, s)
			}
			all[id] = s
			b.servers = append(b.servers, s)
		}
		nt.backends[b.name] = b
		nt.order = append(nt.order, b)
	}

	// First resolution of new names, in parallel, without holding m.mu.
	var wg sync.WaitGroup
	for _, s := range fresh {
		if s.host == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.resolveOnce(context.Background(), s)
		}()
	}
	wg.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	for id, s := range existing {
		if _, ok := all[id]; !ok {
			s.installed = false
			if s.stopDNS != nil {
				close(s.stopDNS)
				s.stopDNS = nil
			}
			m.resubscribeLocked(s)
		}
	}
	for _, s := range all {
		s.installed = true
		if s.host != "" && s.stopDNS == nil {
			s.stopDNS = make(chan struct{})
			if !m.noLoops {
				m.wg.Add(1)
				go m.resolveLoop(s, s.stopDNS)
			}
		}
		m.resubscribeLocked(s)
	}
	m.servers = all
	m.table.Store(nt)
}

func newServer(id identity, hc hcConfig, now time.Time) (*server, error) {
	host, portStr, err := net.SplitHostPort(id.address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	s := &server{id: id, port: uint16(port), nameHash: fnv64a(fnvOffset, []byte(id.server)), hc: hc, lastChange: now}
	s.up.Store(true)
	if a, err := netip.ParseAddr(host); err == nil {
		ap := netip.AddrPortFrom(a.Unmap(), s.port)
		s.addr.Store(&ap)
	} else {
		s.host = host
	}
	return s, nil
}

// resetHealthLocked restarts s's health state (up, never passed). Requires s.mu.
func (m *Manager) resetHealthLocked(s *server, now time.Time, reason string) {
	s.passed, s.fails, s.rises = false, 0, 0
	s.lastErr = ""
	if !s.up.Load() {
		s.up.Store(true)
		s.lastChange = now
		m.logState(s, StateUp, reason, "")
	}
}

func (m *Manager) logState(s *server, state, reason, errText string) {
	addr := ""
	if a := s.addr.Load(); a != nil {
		addr = a.String()
	}
	attrs := []any{events.Attr(events.ProxyServerState),
		"backend", s.id.backend, "server", s.id.server, "addr", addr, "state", state, "reason", reason}
	if errText != "" {
		attrs = append(attrs, "err", errText)
	}
	if state == StateDown {
		m.log.Warn("backend server down", attrs...)
	} else {
		m.log.Info("backend server up", attrs...)
	}
}

// resubscribeLocked attaches s to the health checker it needs (if any). Requires m.mu.
func (m *Manager) resubscribeLocked(s *server) {
	var want checkKey
	need := false
	if s.installed && !m.closed && s.hcConfig().enabled {
		if a := s.addr.Load(); a != nil {
			want, need = checkKey{addr: *a, sendProxy: s.id.sendProxy}, true
		}
	}
	if s.sub != nil && (!need || s.sub.key != want) {
		c := s.sub
		delete(c.subs, s)
		s.sub = nil
		if len(c.subs) == 0 {
			close(c.stop)
			delete(m.checkers, c.key)
		}
	}
	if need && s.sub == nil {
		c := m.checkers[want]
		if c == nil {
			c = &checker{key: want, subs: map[*server]struct{}{}, stop: make(chan struct{})}
			m.checkers[want] = c
			if !m.noLoops {
				m.wg.Add(1)
				go m.checkLoop(c)
			}
		}
		c.subs[s] = struct{}{}
		s.sub = c
	}
}

// checkParams returns the interval and timeout of c from its current subscribers.
func (m *Manager) checkParams(c *checker) (interval, timeout time.Duration, subs []*server) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for s := range c.subs {
		subs = append(subs, s)
		iv := s.hcConfig().interval
		if interval == 0 || iv < interval {
			interval = iv
		}
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}
	timeout = min(interval, time.Duration(m.connectTimeout.Load()))
	return interval, timeout, subs
}

func jitter(d time.Duration) time.Duration {
	// ±10 %.
	return d + time.Duration((rand.Float64()*0.2-0.1)*float64(d))
}

func (m *Manager) checkLoop(c *checker) {
	defer m.wg.Done()
	interval, _, _ := m.checkParams(c)
	t := time.NewTimer(time.Duration(rand.Int64N(int64(interval))))
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		m.checkOnce(c)
		interval, _, _ = m.checkParams(c)
		t.Reset(jitter(interval))
	}
}

// checkOnce runs one probe of c and applies the result to its subscribers.
func (m *Manager) checkOnce(c *checker) {
	_, timeout, _ := m.checkParams(c)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	go func() {
		select {
		case <-c.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	err := m.probe(ctx, c.key)
	cancel()
	select {
	case <-c.stop:
		return
	default:
	}
	_, _, subs := m.checkParams(c)
	now := m.now()
	for _, s := range subs {
		m.applyCheck(s, err, now)
	}
}

func (m *Manager) probe(ctx context.Context, k checkKey) error {
	conn, err := m.dial(ctx, "tcp", k.addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	if k.sendProxy {
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(dl)
		}
		if _, err := conn.Write(proxyproto.AppendV2Local(nil)); err != nil {
			return fmt.Errorf("write PROXY header: %w", err)
		}
	}
	return nil
}

func (m *Manager) applyCheck(s *server, err error, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		m.metrics.HealthCheck(s.id.backend, s.id.server, CheckFail)
		s.lastErr = err.Error()
		s.rises = 0
		s.fails++
		if s.up.Load() && (!s.passed || s.fails >= s.hc.fall) {
			s.up.Store(false)
			s.lastChange = now
			m.logState(s, StateDown, ReasonCheckFailed, s.lastErr)
		}
		return
	}
	m.metrics.HealthCheck(s.id.backend, s.id.server, CheckOK)
	s.lastErr = ""
	s.passed = true
	s.fails = 0
	if s.up.Load() {
		s.rises = 0
		return
	}
	s.rises++
	if s.rises >= s.hc.rise {
		s.rises = 0
		s.up.Store(true)
		s.lastChange = now
		m.logState(s, StateUp, ReasonCheckPassed, "")
	}
}

func (m *Manager) resolveLoop(s *server, stop chan struct{}) {
	defer m.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-stop
		cancel()
	}()
	t := time.NewTimer(time.Duration(m.resolveInterval.Load()))
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		m.resolveOnce(ctx, s)
		t.Reset(time.Duration(m.resolveInterval.Load()))
	}
}

// resolveOnce resolves s's host once and applies the result.
func (m *Manager) resolveOnce(ctx context.Context, s *server) {
	lctx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	addrs, err := m.resolve(lctx, s.host)
	cancel()
	var addr netip.Addr
	if err == nil {
		for _, a := range addrs {
			if a.IsValid() {
				addr = a.Unmap().WithZone("")
				break
			}
		}
		if !addr.IsValid() {
			err = errors.New("no addresses")
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return // stopping
		}
		s.mu.Lock()
		s.dnsErr = err.Error()
		s.mu.Unlock()
		m.metrics.DNSError(s.id.backend, s.id.server)
		m.log.Warn("backend server DNS resolution failed", "backend", s.id.backend, "server", s.id.server, "host", s.host, "err", err)
		return
	}
	ap := netip.AddrPortFrom(addr, s.port)

	m.mu.Lock()
	defer m.mu.Unlock()
	s.mu.Lock()
	s.dnsErr = ""
	old := s.addr.Load()
	if old != nil && *old == ap {
		s.mu.Unlock()
		return
	}
	s.addr.Store(&ap)
	if old != nil {
		m.log.Info("backend server address changed", "backend", s.id.backend, "server", s.id.server, "from", old.String(), "to", ap.String())
		m.resetHealthLocked(s, m.now(), ReasonAddressChanged)
	}
	s.mu.Unlock()
	m.resubscribeLocked(s)
}

// Connect picks a server of the named backend for client (used by "source" balancing), dials
// it with timeouts.connect per attempt, writes header (may be nil) and returns the connection.
// Up to MaxAttempts attempts, each to a different eligible server while untried ones remain.
// Connect errors do not change health state. release must be called exactly once when the
// proxied connection ends; extra calls are ignored. ErrNoServer when no server is eligible (no
// attempt made). On other errors s describes the last server tried.
func (m *Manager) Connect(ctx context.Context, backendName string, client netip.Addr, header []byte) (c net.Conn, s ServerInfo, release func(), err error) {
	b := m.table.Load().backends[backendName]
	if b == nil {
		return nil, ServerInfo{Backend: backendName}, nil, ErrNoServer
	}
	s.Backend = backendName
	timeout := time.Duration(m.connectTimeout.Load())
	var tried []*server
	var lastErr error
	for attempt := 0; attempt < MaxAttempts; attempt++ {
		srv := m.pick(b, client, tried)
		if srv == nil {
			if attempt == 0 {
				return nil, s, nil, ErrNoServer
			}
			break
		}
		tried = append(tried, srv)
		ap := *srv.addr.Load()
		s.Name, s.Addr, s.Attempts = srv.id.server, ap, attempt+1

		srv.active.Add(1)
		start := time.Now()
		conn, reason, err := m.attempt(ctx, ap, header, timeout)
		d := time.Since(start)
		if err == nil {
			s.ConnectTime = d
			m.metrics.ConnectLatency(backendName, d)
			var once atomic.Bool
			return conn, s, func() {
				if once.CompareAndSwap(false, true) {
					srv.active.Add(-1)
				}
			}, nil
		}
		srv.active.Add(-1)
		if ctx.Err() != nil {
			return nil, s, nil, ctx.Err()
		}
		m.metrics.ConnectError(backendName, srv.id.server, reason)
		lastErr = fmt.Errorf("server %s (%s): %w", srv.id.server, ap, err)
	}
	return nil, s, nil, fmt.Errorf("backend %s: %d connect attempts failed, last: %w", backendName, s.Attempts, lastErr)
}

func (m *Manager) attempt(ctx context.Context, ap netip.AddrPort, header []byte, timeout time.Duration) (net.Conn, string, error) {
	deadline := time.Now().Add(timeout)
	conn, err := m.connect(ctx, ap, timeout)
	if err != nil {
		return nil, classify(err), err
	}
	if len(header) > 0 {
		_ = conn.SetWriteDeadline(deadline)
		if _, err := conn.Write(header); err != nil {
			conn.Close()
			return nil, ReasonHeaderWrite, fmt.Errorf("write PROXY header: %w", err)
		}
		_ = conn.SetWriteDeadline(time.Time{})
	}
	return conn, "", nil
}

func classify(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReasonRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return ReasonTimeout
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return ReasonUnreachable
	}
	return ReasonOther
}

// pick chooses a server among the eligible ones, preferring those not in tried.
func (m *Manager) pick(b *backend, client netip.Addr, tried []*server) *server {
	var buf [16]*server
	cands := buf[:0]
	for _, s := range b.servers {
		if s.eligible() && !contains(tried, s) {
			cands = append(cands, s)
		}
	}
	if len(cands) == 0 && len(tried) > 0 {
		for _, s := range b.servers {
			if s.eligible() {
				cands = append(cands, s)
			}
		}
	}
	if len(cands) == 0 {
		return nil
	}
	switch b.balance {
	case config.BalanceSource:
		ch := clientHash(client)
		var best *server
		var bestScore uint64
		for _, s := range cands {
			if sc := score(s.nameHash, ch); best == nil || sc > bestScore {
				best, bestScore = s, sc
			}
		}
		return best
	case config.BalanceLeastConn:
		var tbuf [16]*server
		ties := tbuf[:0]
		least := int64(-1)
		for _, s := range cands {
			n := s.active.Load()
			switch {
			case least < 0 || n < least:
				least = n
				ties = append(ties[:0], s)
			case n == least:
				ties = append(ties, s)
			}
		}
		return ties[(b.rr.Add(1)-1)%uint64(len(ties))]
	default:
		return cands[(b.rr.Add(1)-1)%uint64(len(cands))]
	}
}

func contains(ss []*server, s *server) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// Fixed hash for source balancing: FNV-1a 64 followed by a 64-bit finaliser (splitmix64), so
// assignments are the same in every process and version.
const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func fnv64a(h uint64, b []byte) uint64 {
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime
	}
	return h
}

func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func clientHash(a netip.Addr) uint64 {
	var b [16]byte
	if a.IsValid() {
		b = a.Unmap().As16()
	}
	return mix64(fnv64a(fnvOffset, b[:]))
}

func score(serverHash, clientHash uint64) uint64 {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], serverHash)
	binary.BigEndian.PutUint64(b[8:], clientHash)
	return mix64(fnv64a(fnvOffset, b[:]))
}

// Status reports every backend and server, in config order.
func (m *Manager) Status() []BackendStatus {
	t := m.table.Load()
	out := make([]BackendStatus, 0, len(t.order))
	for _, b := range t.order {
		bs := BackendStatus{Name: b.name, Balance: b.balance, Servers: make([]ServerStatus, 0, len(b.servers))}
		for _, s := range b.servers {
			s.mu.Lock()
			ss := ServerStatus{
				Name:        s.id.server,
				Address:     s.id.address,
				HealthCheck: s.hc.enabled,
				Up:          s.up.Load(),
				Eligible:    s.eligible(),
				Active:      s.active.Load(),
				LastError:   s.lastErr,
				LastChange:  s.lastChange,
				DNSError:    s.dnsErr,
			}
			if a := s.addr.Load(); a != nil {
				ss.Resolved = a.String()
			}
			s.mu.Unlock()
			bs.Servers = append(bs.Servers, ss)
		}
		out = append(out, bs)
	}
	return out
}

// Close stops all checks and resolvers and waits for their goroutines. Connect keeps working
// with the last state; Update becomes a no-op.
func (m *Manager) Close() {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		for _, s := range m.servers {
			if s.stopDNS != nil {
				close(s.stopDNS)
				s.stopDNS = nil
			}
			m.resubscribeLocked(s)
		}
	}
	m.mu.Unlock()
	m.wg.Wait()
}
