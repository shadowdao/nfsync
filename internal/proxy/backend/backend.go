// Package backend manages the built-in proxy's backend servers: balancing, connect attempts,
// the backend queue, health checks and DNS resolution. It implements sections 2.4, 2.5 and 2.7
// of docs/design/builtin-proxy.md, the proxy_server_state event of section 3.7 and the health,
// DNS and drain state handed over on a binary upgrade (section 5.3).
//
// # Eligibility and balancing
//
// A server is eligible when it is up (by health check, or checks disabled), resolved, not
// draining (SetDrain) and its weight is above 0. Backup servers are used only while no
// non-backup server is eligible; then all eligible backups are used with the backend's
// algorithm. A full server (active connections at its max_connections) is skipped but stays
// eligible: when every eligible server is full, connections queue (see Dialing.Wait) rather
// than spill over to backups.
//
//   - roundrobin: smooth weighted round robin (nginx's), over the effective weights, under a
//     per-backend mutex. Its state restarts on every Update.
//   - leastconn: the lowest (active+1)/effective weight; ties are broken round-robin.
//   - source: weighted rendezvous hashing, score weight/-ln(h) with h in (0,1) from the fixed
//     client/server-name hash, so a weight change moves only a proportional share of clients.
//     With equal weights the mapping is that of plain rendezvous hashing (0.2.x). Slow start
//     does not apply.
//
// # Choices where the design note is silent
//
//   - Retries: an attempt prefers eligible, non-full servers not yet tried by this connection.
//     Once none is left, further attempts (up to 3 in all) go to tried ones again, so a backend
//     with one server gets 3 attempts.
//   - Slow start: after a down to up transition (rise, checks disabled on a down server, an
//     address change that restarts a down server's health), the effective weight ramps linearly
//     from 5% to 100% of the weight over the backend's slow_start. Not for new servers, at
//     process start, after Restore, or when a server stops draining.
//   - Queue (HAProxy-like): FIFO per backend name, kept across Update. When a connection ends
//     on a server (release, or a failed attempt) while the queue is not empty, its slot passes
//     to the head waiter if the server is still eligible and within its limit; otherwise the
//     queue is re-dispatched over all servers. New arrivals queue behind waiters. Whenever
//     eligibility changes (Update, health, DNS, drain) the queue is re-dispatched; when no
//     server of the backend is eligible any more (or the backend was removed), every waiter is
//     woken without a slot, so its Next fails fast instead of waiting for the queue timeout.
//     Waiters keep their place across an Update that leaves their backend usable.
//   - Shared health checks: servers share one probe when everything that defines it is equal
//     (address including the check port, send_proxy_v2, type, payloads, HTTP request and
//     expected statuses, TLS and its server name). The probe runs at the smallest interval of
//     its servers, with the smallest timeout; each server applies its own fall and rise.
//   - DNS: every name-based server resolves on its own schedule (no sharing between servers).
//     A server that has never resolved is ineligible and has no health check. A resolved address
//     is unmapped (a v4-mapped IPv6 answer becomes IPv4).
//   - Turning health checks on or off for a carried-over server restarts its health state (up,
//     never passed); turning them off brings a down server up at once. Changing other check
//     settings keeps the health state and moves the server to the matching probe.
//   - Weight, backup, max_connections and slow_start may change on Update without restarting a
//     server's state; draining is kept across Update and upgrades.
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
	"math"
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
)

// ErrNoServer is returned by Connect when no server of the backend is eligible.
var ErrNoServer = errors.New("no eligible server")

// ErrQueueTimeout is returned by Connect (and Dialing.Err after Dialing.QueueTimedOut) when a
// connection waited in the backend queue for timeouts.queue without getting a server. It wraps
// ErrNoServer, so errors.Is(err, ErrNoServer) holds as well; test ErrQueueTimeout first to tell
// the two apart.
var ErrQueueTimeout = fmt.Errorf("queue timeout: %w", ErrNoServer)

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
	// DialUDP opens a connected UDP socket for udp health checks. Default:
	// net.Dialer.DialContext.
	DialUDP func(ctx context.Context, network, addr string) (net.Conn, error)
	// Now is the clock of health state, slow start and status. Default time.Now.
	Now     func() time.Time
	Metrics Metrics // may be nil
}

// Metrics receives counters (the core implements it; nil is allowed).
type Metrics interface {
	HealthCheck(backend, server, result string)  // result CheckOK / CheckFail
	ConnectError(backend, server, reason string) // reason Reason*
	ConnectLatency(backend string, d time.Duration)
	DNSError(backend, server string)
	// Queued reports the number of connections waiting in the backend's queue (a gauge). It is
	// called with an internal lock held whenever the number changes, and with 0 when a backend
	// is removed.
	Queued(backend string, n int)
	// QueueTimeout counts a connection that left the queue at timeouts.queue.
	QueueTimeout(backend string)
}

type noMetrics struct{}

func (noMetrics) Queued(string, int)  {}
func (noMetrics) QueueTimeout(string) {}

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
	Name    string `json:"name"`
	Balance string `json:"balance"`
	// Queued is the number of connections waiting in the backend's queue.
	Queued  int            `json:"queued"`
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
	// Eligible is Up, resolved, not draining and a weight above 0: the server may receive new
	// connections (backups only while no other server is eligible; not while full).
	Eligible bool  `json:"eligible"`
	Active   int64 `json:"active_connections"`
	// Weight is the configured weight; EffectiveWeight is set only while slow start reduces it.
	Weight          int     `json:"weight"`
	EffectiveWeight float64 `json:"effective_weight,omitempty"`
	Backup          bool    `json:"backup,omitempty"`
	// MaxConnections is the server's limit (0: unlimited).
	MaxConnections int `json:"max_connections,omitempty"`
	// Draining is set by SetDrain: no new connections, existing ones continue.
	Draining bool `json:"draining,omitempty"`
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
	dialUDP func(ctx context.Context, network, addr string) (net.Conn, error)
	now     func() time.Time
	metrics Metrics

	// noLoops disables check and resolver goroutines (tests drive them by hand).
	noLoops bool

	table           atomic.Pointer[table]
	dialInjected    bool         // Options.Dial set: Dialing unusable
	connectTimeout  atomic.Int64 // time.Duration
	queueTimeout    atomic.Int64 // time.Duration
	resolveInterval atomic.Int64 // time.Duration

	updateMu sync.Mutex // serialises Update

	mu       sync.Mutex // guards the fields below and the subscription fields of servers
	closed   bool
	servers  map[identity]*server
	checkers map[checkKey]*checker
	restored map[identity]savedServer
	queues   map[string]*queue // by backend name, kept across Update

	wg sync.WaitGroup
}

type table struct {
	backends map[string]*backend
	order    []*backend
}

type backend struct {
	name      string
	balance   string
	slowStart int64 // ns; 0: none
	servers   []*server
	q         *queue
	rr        atomic.Uint64 // leastconn tie-break

	mu sync.Mutex // guards cw
	cw []int64    // smooth weighted round robin current weights, by index in servers
}

type identity struct {
	backend, server, address string
	sendProxy                bool
}

// checkKey is everything that defines a probe: servers with equal keys share one.
type checkKey struct {
	addr      netip.AddrPort // the check port applied
	sendProxy bool
	spec      checkSpec // with host set to the Host header used (http only)
	sni       string    // TLS server name ("" without TLS or when none applies)
}

// checkSpec is a backend's check definition, comparable.
type checkSpec struct {
	typ          string // config.HealthCheckTCP, HTTP or UDP
	port         uint16 // 0: the server's port
	send, expect string // decoded payloads
	path, host   string // http; host "": the server's host
	status       string // http expected statuses, comma separated; "": 200-399
	tls          bool
	bad          string // a configuration error: every probe fails with it
}

type hcConfig struct {
	enabled    bool
	interval   time.Duration
	fall, rise int
	spec       checkSpec
}

type server struct {
	id       identity
	host     string // empty for an IP literal
	hostname string // the configured host: DNS name or IP literal
	port     uint16
	nameHash uint64
	q        *queue // the queue of the server's backend (fixed: identity includes the backend)

	active atomic.Int64
	up     atomic.Bool                    // health state
	addr   atomic.Pointer[netip.AddrPort] // nil while never resolved

	// Settings of the current config (not part of the identity), and runtime flags.
	weight   atomic.Int32
	backup   atomic.Bool
	maxConn  atomic.Int64 // 0: unlimited
	draining atomic.Bool
	live     atomic.Bool  // in the current table
	upSince  atomic.Int64 // unix ns of the last down to up transition (slow start); 0: none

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

// eligible reports whether s may take new connections (ignoring backup and fullness).
func (s *server) eligible() bool {
	return s.up.Load() && s.addr.Load() != nil && !s.draining.Load() && s.weight.Load() > 0
}

// full reports whether s is at its connection limit.
func (s *server) full() bool {
	mc := s.maxConn.Load()
	return mc > 0 && s.active.Load() >= mc
}

// acquire counts a connection on s unless s is full.
func (s *server) acquire() bool {
	mc := s.maxConn.Load()
	if mc <= 0 {
		s.active.Add(1)
		return true
	}
	for {
		n := s.active.Load()
		if n >= mc {
			return false
		}
		if s.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// ewScale is the fixed-point scale of effective weights.
const ewScale = 1000

// ew is s's effective weight at now (unix ns; 0: ignore slow start) with the backend's slow
// start ss (ns).
func (s *server) ew(now, ss int64) int64 {
	w := int64(s.weight.Load()) * ewScale
	if now == 0 || ss <= 0 {
		return w
	}
	since := s.upSince.Load()
	if since == 0 {
		return w
	}
	el := max(now-since, 0)
	if el >= ss {
		return w
	}
	f := 0.05 + 0.95*float64(el)/float64(ss)
	return max(1, int64(float64(w)*f))
}

// markUp records a down to up transition at now (starts slow start).
func (s *server) markUp(now time.Time) {
	s.up.Store(true)
	s.upSince.Store(now.UnixNano())
}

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
		dialUDP:  o.DialUDP,
		now:      o.Now,
		metrics:  o.Metrics,
		servers:  map[identity]*server{},
		checkers: map[checkKey]*checker{},
		queues:   map[string]*queue{},
	}
	if m.dialUDP == nil {
		var d net.Dialer
		m.dialUDP = d.DialContext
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
	m.queueTimeout.Store(int64(handoff.DefaultQueueTimeout))
	m.resolveInterval.Store(int64(30 * time.Second))
	return m
}

// Update installs the backends of a new config. Server state (health, resolved address, active
// connection counts, drain) carries over for servers whose identity (backend name, server name,
// address string, send_proxy_v2) is unchanged; their weight, backup flag and max_connections
// take the new values. New servers start up but unproven (section 2.5); removed servers stop
// their checks and resolvers. The queue of a backend whose name remains is kept and
// re-dispatched over the new servers; waiters of removed backends are woken. It is safe to call
// concurrently with Connect and Dialing. It returns after the first resolution attempt of new
// DNS names has completed or failed (each bounded by ResolveTimeout). State given to Restore is
// used for new servers of matching identity and dropped afterwards.
func (m *Manager) Update(backends []handoff.Backend, t handoff.Timeouts, resolveInterval time.Duration) {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()

	if t.Connect > 0 {
		m.connectTimeout.Store(int64(t.Connect.D()))
	}
	m.queueTimeout.Store(int64(t.Queue.Or(handoff.DefaultQueueTimeout)))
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
	oldQueues := m.queues
	m.restored = nil
	m.mu.Unlock()

	now := m.now()
	nt := &table{backends: make(map[string]*backend, len(backends))}
	all := map[identity]*server{}
	queues := make(map[string]*queue, len(backends))
	var fresh []*server
	for _, hb := range backends {
		q := oldQueues[hb.Name]
		if q == nil {
			q = &queue{name: hb.Name}
		}
		queues[hb.Name] = q
		b := &backend{name: hb.Name, balance: hb.Balance, slowStart: int64(max(hb.SlowStart.D(), 0)), q: q}
		hc := hcConfig{
			enabled:  hb.HealthCheck.Enabled,
			interval: hb.HealthCheck.Interval.D(),
			fall:     max(hb.HealthCheck.Fall, 1),
			rise:     max(hb.HealthCheck.Rise, 1),
			spec:     parseCheck(hb.HealthCheck),
		}
		if hc.interval <= 0 {
			hc.interval = 2 * time.Second
		}
		if hc.enabled && hc.spec.bad != "" {
			m.log.Error("backend health check unusable; its servers will be marked down", "backend", hb.Name, "err", hc.spec.bad)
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
				s.q = q
				if st, ok := restored[id]; ok {
					s.restore(st)
				}
				fresh = append(fresh, s)
			}
			s.weight.Store(int32(min(max(hs.W(), 0), 256)))
			s.backup.Store(hs.Backup)
			s.maxConn.Store(int64(max(hs.MaxConnections, 0)))
			all[id] = s
			b.servers = append(b.servers, s)
		}
		b.cw = make([]int64, len(b.servers))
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
	if m.closed {
		m.mu.Unlock()
		return
	}
	for id, s := range existing {
		if _, ok := all[id]; !ok {
			s.installed = false
			s.live.Store(false)
			if s.stopDNS != nil {
				close(s.stopDNS)
				s.stopDNS = nil
			}
			m.resubscribeLocked(s)
		}
	}
	for _, s := range all {
		s.installed = true
		s.live.Store(true)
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
	m.queues = queues
	m.table.Store(nt)
	m.mu.Unlock()

	// Re-dispatch the queues over the new table; wake the waiters of removed backends.
	for name, q := range oldQueues {
		if queues[name] != q {
			m.kick(q)
			m.metrics.Queued(name, 0)
		}
	}
	for _, q := range queues {
		m.kick(q)
	}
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
	s := &server{id: id, hostname: host, port: uint16(port), nameHash: fnv64a(fnvOffset, []byte(id.server)), hc: hc, lastChange: now}
	s.up.Store(true)
	s.weight.Store(1)
	if a, err := netip.ParseAddr(host); err == nil {
		ap := netip.AddrPortFrom(a.Unmap(), s.port)
		s.addr.Store(&ap)
	} else {
		s.host = host
	}
	return s, nil
}

// resetHealthLocked restarts s's health state (up, never passed). Requires s.mu. It reports
// whether s came up (the caller kicks the queue once it has released its locks).
func (m *Manager) resetHealthLocked(s *server, now time.Time, reason string) bool {
	s.passed, s.fails, s.rises = false, 0, 0
	s.lastErr = ""
	if !s.up.Load() {
		s.markUp(now)
		s.lastChange = now
		m.logState(s, StateUp, reason, "")
		return true
	}
	return false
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
	if hc := s.hcConfig(); s.installed && !m.closed && hc.enabled {
		if a := s.addr.Load(); a != nil {
			want, need = s.checkKey(*a, hc.spec), true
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
		if m.applyCheck(s, err, now) {
			m.kick(s.q)
		}
	}
}

// applyCheck applies one check result to s and reports whether its health state changed.
func (m *Manager) applyCheck(s *server, err error, now time.Time) bool {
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
			return true
		}
		return false
	}
	m.metrics.HealthCheck(s.id.backend, s.id.server, CheckOK)
	s.lastErr = ""
	s.passed = true
	s.fails = 0
	if s.up.Load() {
		s.rises = 0
		return false
	}
	s.rises++
	if s.rises >= s.hc.rise {
		s.rises = 0
		s.markUp(now)
		s.lastChange = now
		m.logState(s, StateUp, ReasonCheckPassed, "")
		return true
	}
	return false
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
	s.mu.Lock()
	s.dnsErr = ""
	old := s.addr.Load()
	if old != nil && *old == ap {
		s.mu.Unlock()
		m.mu.Unlock()
		return
	}
	s.addr.Store(&ap)
	if old != nil {
		m.log.Info("backend server address changed", "backend", s.id.backend, "server", s.id.server, "from", old.String(), "to", ap.String())
		m.resetHealthLocked(s, m.now(), ReasonAddressChanged)
	}
	s.mu.Unlock()
	m.resubscribeLocked(s)
	m.mu.Unlock()
	// A first resolution or a restart may make room for waiters.
	m.kick(s.q)
}

// Connect picks a server of the named backend for client (used by "source" balancing), dials
// it with timeouts.connect per attempt, writes header (may be nil) and returns the connection.
// Up to MaxAttempts attempts, each to a different eligible server while untried ones remain.
// When every eligible server is full (max_connections) it waits in the backend queue for up to
// timeouts.queue (ErrQueueTimeout) or until ctx is done. Connect errors do not change health
// state. release must be called exactly once when the proxied connection ends; extra calls are
// ignored. ErrNoServer when no server is eligible (no attempt made). On other errors s
// describes the last server tried.
func (m *Manager) Connect(ctx context.Context, backendName string, client netip.Addr, header []byte) (c net.Conn, s ServerInfo, release func(), err error) {
	d := &Dialing{}
	m.Begin(d, backendName, client)
	var (
		woken    chan struct{}
		wake     func()
		deadline *time.Timer
	)
	defer func() {
		if deadline != nil {
			deadline.Stop()
		}
	}()
	for {
		ap, timeout, r := d.Next()
		switch r {
		case PickNone:
			return nil, d.Info(), nil, d.Err()
		case PickFull:
			if woken == nil {
				woken = make(chan struct{}, 1)
				wake = func() { woken <- struct{}{} }
				deadline = time.NewTimer(timeout)
			}
			if !d.Wait(wake) {
				continue
			}
			select {
			case <-woken:
				continue
			case <-deadline.C:
				d.QueueTimedOut()
				return nil, d.Info(), nil, d.Err()
			case <-ctx.Done():
				d.Cancel()
				return nil, d.Info(), nil, ctx.Err()
			}
		}
		conn, reason, err := m.attempt(ctx, ap, header, timeout)
		if err == nil {
			return conn, d.Connected(), d.Release, nil
		}
		if ctx.Err() != nil {
			d.Release()
			return nil, d.Info(), nil, ctx.Err()
		}
		d.Failed(reason, err)
	}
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

// pick chooses a server of b for client and counts the connection on it (PickOK). PickNone:
// no server is eligible. PickFull: every eligible server is full, or queued is set (there are
// waiters, which new arrivals must not overtake). Backup servers are considered only while no
// other server is eligible.
func (m *Manager) pick(b *backend, client netip.Addr, tried []*server, queued bool) (*server, Pick) {
	primary, backup := false, false
	for _, s := range b.servers {
		if s.eligible() {
			if !s.backup.Load() {
				primary = true
				break
			}
			backup = true
		}
	}
	if !primary && !backup {
		return nil, PickNone
	}
	if queued {
		return nil, PickFull
	}
	var now int64
	if b.slowStart > 0 && b.balance != config.BalanceSource {
		now = m.now().UnixNano()
	}
	// Another goroutine may fill the chosen server between choice and reservation: choose again.
	for range 4 {
		s := m.choose(b, client, tried, !primary, now)
		if s == nil {
			return nil, PickFull
		}
		if s.acquire() {
			return s, PickOK
		}
	}
	return nil, PickFull
}

// candidate reports whether s may be chosen in the tier (backups or not), avoiding tried
// servers when avoid is set.
func candidate(s *server, backupTier, avoid bool, tried []*server) bool {
	return s.eligible() && s.backup.Load() == backupTier && !s.full() && !(avoid && contains(tried, s))
}

// choose applies b's algorithm to the candidates, preferring servers not in tried.
func (m *Manager) choose(b *backend, client netip.Addr, tried []*server, backupTier bool, now int64) *server {
	avoid := false
	if len(tried) > 0 {
		for _, s := range b.servers {
			if candidate(s, backupTier, true, tried) {
				avoid = true
				break
			}
		}
	}
	switch b.balance {
	case config.BalanceSource:
		// Weighted rendezvous hashing: the highest weight/-ln(h) wins, h in (0,1) from the
		// fixed hash; ties (equal weights and equal top 53 bits) by the full hash.
		ch := clientHash(client)
		var best *server
		var bestScore float64
		var bestRaw uint64
		for _, s := range b.servers {
			if !candidate(s, backupTier, avoid, tried) {
				continue
			}
			raw := score(s.nameHash, ch)
			h := (float64(raw>>11) + 0.5) / (1 << 53)
			sc := float64(s.weight.Load()) / -math.Log(h)
			if best == nil || sc > bestScore || sc == bestScore && raw > bestRaw {
				best, bestScore, bestRaw = s, sc, raw
			}
		}
		return best
	case config.BalanceLeastConn:
		// The lowest (active+1)/weight, compared by cross-multiplication.
		var tbuf [16]*server
		ties := tbuf[:0]
		var bn, bw int64
		for _, s := range b.servers {
			if !candidate(s, backupTier, avoid, tried) {
				continue
			}
			n, w := s.active.Load()+1, s.ew(now, b.slowStart)
			if len(ties) == 0 {
				ties, bn, bw = append(ties, s), n, w
				continue
			}
			switch l, r := n*bw, bn*w; {
			case l < r:
				ties, bn, bw = append(ties[:0], s), n, w
			case l == r:
				ties = append(ties, s)
			}
		}
		if len(ties) == 0 {
			return nil
		}
		return ties[(b.rr.Add(1)-1)%uint64(len(ties))]
	default:
		// Smooth weighted round robin (nginx).
		b.mu.Lock()
		defer b.mu.Unlock()
		var total int64
		best := -1
		for i, s := range b.servers {
			if !candidate(s, backupTier, avoid, tried) {
				continue
			}
			w := s.ew(now, b.slowStart)
			b.cw[i] += w
			total += w
			if best < 0 || b.cw[i] > b.cw[best] {
				best = i
			}
		}
		if best < 0 {
			return nil
		}
		b.cw[best] -= total
		return b.servers[best]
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
	now := m.now().UnixNano()
	out := make([]BackendStatus, 0, len(t.order))
	for _, b := range t.order {
		bs := BackendStatus{Name: b.name, Balance: b.balance, Queued: int(b.q.n.Load()), Servers: make([]ServerStatus, 0, len(b.servers))}
		for _, s := range b.servers {
			s.mu.Lock()
			ss := ServerStatus{
				Name:           s.id.server,
				Address:        s.id.address,
				HealthCheck:    s.hc.enabled,
				Up:             s.up.Load(),
				Eligible:       s.eligible(),
				Active:         s.active.Load(),
				Weight:         int(s.weight.Load()),
				Backup:         s.backup.Load(),
				MaxConnections: int(s.maxConn.Load()),
				Draining:       s.draining.Load(),
				LastError:      s.lastErr,
				LastChange:     s.lastChange,
				DNSError:       s.dnsErr,
			}
			if a := s.addr.Load(); a != nil {
				ss.Resolved = a.String()
			}
			s.mu.Unlock()
			if b.balance != config.BalanceSource {
				if ew := s.ew(now, b.slowStart); ew < int64(ss.Weight)*ewScale {
					ss.EffectiveWeight = float64(ew) / ewScale
				}
			}
			bs.Servers = append(bs.Servers, ss)
		}
		out = append(out, bs)
	}
	return out
}

// SetDrain sets or clears the drain flag of a server of the current config: a draining server
// takes no new connections (queued ones included); established ones continue. The flag is kept
// across Update for the same server identity and across upgrades (State, Restore). Clearing it
// does not start slow start.
func (m *Manager) SetDrain(backendName, serverName string, drain bool) error {
	b := m.table.Load().backends[backendName]
	if b == nil {
		return fmt.Errorf("unknown backend %q", backendName)
	}
	for _, s := range b.servers {
		if s.id.server != serverName {
			continue
		}
		if s.draining.Swap(drain) != drain {
			m.log.Info("backend server drain changed", "backend", backendName, "server", serverName, "draining", drain)
			m.kick(s.q)
		}
		return nil
	}
	return fmt.Errorf("backend %q has no server %q", backendName, serverName)
}

// QueueTimeout returns timeouts.queue of the current config (the default before the first
// Update).
func (m *Manager) QueueTimeout() time.Duration { return time.Duration(m.queueTimeout.Load()) }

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
