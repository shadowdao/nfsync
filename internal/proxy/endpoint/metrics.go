package endpoint

// Prometheus metrics of the proxy (design note section 3.7), in the text
// exposition format 0.0.4, written by hand like the agent's
// (internal/report/metrics.go) so the static binary does not carry
// client_golang.
//
// Counters and histograms are cumulative since process start and owned by
// *Metrics; gauges describe the current state and come from the daemon at
// scrape time (Gauges). Label values are listener, backend and server names
// (validated by the manifest schema) or members of fixed sets; a value
// outside its fixed set is counted as "other". There are no client-address
// labels.

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// MetricsContentType is the Content-Type of GET /metrics.
const MetricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// Listener states (nfsync_proxy_listener_state), the same strings as the
// proxy core's State* constants.
var ListenerStates = []string{"enforcing", "failed_closed", "failed_closed_new", "failed_open"}

// Fixed label value sets. A value outside its set is reported as other.
var (
	verdicts      = []string{"allow", "bad_header", "connect_failed", "deny", "fail_closed", "no_server"}
	headerReasons = []string{
		string(proxyproto.ReasonTimeout), string(proxyproto.ReasonEOF), string(proxyproto.ReasonBadSignature),
		string(proxyproto.ReasonBadV1), string(proxyproto.ReasonBadVersion), string(proxyproto.ReasonBadCommand),
		string(proxyproto.ReasonBadFamily), string(proxyproto.ReasonTooLong), string(proxyproto.ReasonBadTLV),
		string(proxyproto.ReasonCRCMismatch),
	}
	connectReasons = []string{backend.ReasonRefused, backend.ReasonTimeout, backend.ReasonUnreachable,
		backend.ReasonHeaderWrite, backend.ReasonOther}
	checkResults = []string{backend.CheckOK, backend.CheckFail}
	limitScopes  = []string{"listener", "global"}
)

const other = "other"

// Histogram buckets (upper bounds, seconds). Coarse on purpose: one series
// per listener or backend, a dozen buckets each.
var (
	DurationBuckets = []float64{1, 5, 10, 30, 60, 300, 900, 1800, 3600}
	ConnectBuckets  = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
)

// Gauges is the current state, filled by the daemon at scrape time.
type Gauges struct {
	// Active is the number of open connections per listener.
	Active map[string]int
	// ListenerStates is each listener's state, one of ListenerStates.
	ListenerStates map[string]string
	// Backends is the backend manager's Status.
	Backends []backend.BackendStatus
	// Config is the served config; nil before the first one.
	Config *ConfigInfo
	// EventsSuppressed counts log events dropped by the rate limits.
	EventsSuppressed uint64
	// StartTime is the process start time (omitted when zero).
	StartTime time.Time
	// Version is the build version.
	Version string
}

// ConfigInfo describes the served config.
type ConfigInfo struct {
	ManifestVersion int64
	Hash            string
	AppliedAt       time.Time
}

type histogram struct {
	bounds []float64
	counts []uint64 // per bucket, not cumulative; len(bounds)+1 (last is +Inf)
	sum    float64
	n      uint64
}

func newHistogram(bounds []float64) *histogram {
	return &histogram{bounds: bounds, counts: make([]uint64, len(bounds)+1)}
}

func (h *histogram) observe(v float64) {
	i, _ := slices.BinarySearch(h.bounds, v) // first bound >= v (le is inclusive)
	h.counts[i]++
	h.sum += v
	h.n++
}

type key2 struct{ a, b string }
type key3 struct{ a, b, c string }

// Metrics holds the proxy's counters and histograms. It implements
// proxy.Metrics and backend.Metrics. The zero value is not usable; use
// NewMetrics. Methods are safe for concurrent use.
type Metrics struct {
	mu            sync.Mutex
	connections   map[key2]uint64 // listener, verdict
	bytes         map[key2]uint64 // listener, direction
	duration      map[string]*histogram
	connect       map[string]*histogram
	connectErrors map[key3]uint64 // backend, server, reason
	healthChecks  map[key3]uint64 // backend, server, result
	dnsErrors     map[key2]uint64 // backend, server
	headerErrors  map[key2]uint64 // listener, reason
	revoked       map[string]uint64
	revSkipped    map[string]uint64
	limits        map[key2]uint64 // listener, scope
	queueTimeouts map[string]uint64
	queued        map[string]int // backend: current waiters (a gauge; 0 is not stored)
	panics        uint64
}

// NewMetrics returns empty counters.
func NewMetrics() *Metrics {
	return &Metrics{
		connections:   map[key2]uint64{},
		bytes:         map[key2]uint64{},
		duration:      map[string]*histogram{},
		connect:       map[string]*histogram{},
		connectErrors: map[key3]uint64{},
		healthChecks:  map[key3]uint64{},
		dnsErrors:     map[key2]uint64{},
		headerErrors:  map[key2]uint64{},
		revoked:       map[string]uint64{},
		revSkipped:    map[string]uint64{},
		limits:        map[key2]uint64{},
		queueTimeouts: map[string]uint64{},
		queued:        map[string]int{},
	}
}

func oneOf(v string, set []string) string {
	if slices.Contains(set, v) {
		return v
	}
	return other
}

// Connection counts a finished connection by verdict (proxy.Metrics).
func (m *Metrics) Connection(listener, verdict string) {
	m.mu.Lock()
	m.connections[key2{listener, oneOf(verdict, verdicts)}]++
	m.mu.Unlock()
}

// Closed records the bytes and duration of an allowed connection
// (proxy.Metrics).
func (m *Metrics) Closed(listener string, bytesIn, bytesOut int64, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bytes[key2{listener, "in"}] += uint64(max(bytesIn, 0))
	m.bytes[key2{listener, "out"}] += uint64(max(bytesOut, 0))
	h := m.duration[listener]
	if h == nil {
		h = newHistogram(DurationBuckets)
		m.duration[listener] = h
	}
	h.observe(max(d, 0).Seconds())
}

// HeaderError counts a rejected PROXY header (proxy.Metrics).
func (m *Metrics) HeaderError(listener, reason string) {
	m.mu.Lock()
	m.headerErrors[key2{listener, oneOf(reason, headerReasons)}]++
	m.mu.Unlock()
}

// Revoked counts connections closed by revocation (proxy.Metrics).
func (m *Metrics) Revoked(listener string, n int) {
	if n <= 0 {
		return
	}
	m.mu.Lock()
	m.revoked[listener] += uint64(n)
	m.mu.Unlock()
}

// RevocationSkipped counts revocations skipped over max_kills (proxy.Metrics).
func (m *Metrics) RevocationSkipped(listener string) {
	m.mu.Lock()
	m.revSkipped[listener]++
	m.mu.Unlock()
}

// LimitReached counts the times a listener stopped accepting at a limit; scope is "listener"
// or "global" (proxy.Metrics).
func (m *Metrics) LimitReached(listener, scope string) {
	m.mu.Lock()
	m.limits[key2{listener, oneOf(scope, limitScopes)}]++
	m.mu.Unlock()
}

// Panic counts a recovered panic in a connection handler (proxy.Metrics).
func (m *Metrics) Panic() {
	m.mu.Lock()
	m.panics++
	m.mu.Unlock()
}

// HealthCheck counts a health check by result (backend.Metrics).
func (m *Metrics) HealthCheck(backendName, server, result string) {
	m.mu.Lock()
	m.healthChecks[key3{backendName, server, oneOf(result, checkResults)}]++
	m.mu.Unlock()
}

// ConnectError counts a failed connect attempt (backend.Metrics).
func (m *Metrics) ConnectError(backendName, server, reason string) {
	m.mu.Lock()
	m.connectErrors[key3{backendName, server, oneOf(reason, connectReasons)}]++
	m.mu.Unlock()
}

// ConnectLatency records a successful connect's duration (backend.Metrics).
func (m *Metrics) ConnectLatency(backendName string, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.connect[backendName]
	if h == nil {
		h = newHistogram(ConnectBuckets)
		m.connect[backendName] = h
	}
	h.observe(max(d, 0).Seconds())
}

// DNSError counts a failed resolution (backend.Metrics).
func (m *Metrics) DNSError(backendName, server string) {
	m.mu.Lock()
	m.dnsErrors[key2{backendName, server}]++
	m.mu.Unlock()
}

// Queued records the number of connections waiting in a backend's queue (backend.Metrics).
func (m *Metrics) Queued(backendName string, n int) {
	m.mu.Lock()
	if n > 0 {
		m.queued[backendName] = n
	} else {
		delete(m.queued, backendName)
	}
	m.mu.Unlock()
}

// QueueTimeout counts a connection that left a backend's queue at timeouts.queue
// (backend.Metrics).
func (m *Metrics) QueueTimeout(backendName string) {
	m.mu.Lock()
	m.queueTimeouts[backendName]++
	m.mu.Unlock()
}

// Exposition.

type metricType string

const (
	typeGauge     metricType = "gauge"
	typeCounter   metricType = "counter"
	typeHistogram metricType = "histogram"
)

// series is one labelled series: a value, or a histogram.
type series struct {
	labels []string // name, value, name, value, ...
	value  float64
	hist   *histogram
}

type family struct {
	name, help string
	typ        metricType
	series     []series
}

var (
	metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNameRE  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// WriteText writes every metric in the Prometheus text format 0.0.4:
// families sorted by name, series by their formatted labels, histogram
// buckets in ascending order followed by _sum and _count. Families without
// series are omitted. The output is deterministic for the same state.
func (m *Metrics) WriteText(w io.Writer, g Gauges) error {
	return writeFamilies(w, m.families(g))
}

func (m *Metrics) families(g Gauges) []family {
	v := func(x float64, labels ...string) series { return series{labels: labels, value: x} }
	gauge := func(name, help string, ss []series) family {
		return family{name: name, help: help, typ: typeGauge, series: ss}
	}
	ctr := func(name, help string, ss []series) family {
		return family{name: name, help: help, typ: typeCounter, series: ss}
	}
	hist := func(name, help, label string, hs map[string]*histogram) family {
		var ss []series
		for k, h := range hs {
			c := *h
			c.counts = slices.Clone(h.counts)
			ss = append(ss, series{labels: []string{label, k}, hist: &c})
		}
		return family{name: name, help: help, typ: typeHistogram, series: ss}
	}
	c1 := func(mp map[string]uint64, l string) []series {
		var ss []series
		for k, n := range mp {
			ss = append(ss, v(float64(n), l, k))
		}
		return ss
	}
	c2 := func(mp map[key2]uint64, la, lb string) []series {
		var ss []series
		for k, n := range mp {
			ss = append(ss, v(float64(n), la, k.a, lb, k.b))
		}
		return ss
	}
	c3 := func(mp map[key3]uint64, la, lb, lc string) []series {
		var ss []series
		for k, n := range mp {
			ss = append(ss, v(float64(n), la, k.a, lb, k.b, lc, k.c))
		}
		return ss
	}

	// Listeners known from the current state get zero-valued connection
	// and byte series so rates work from their first connection.
	var listeners []string
	for l := range g.ListenerStates {
		listeners = append(listeners, l)
	}
	for l := range g.Active {
		if _, ok := g.ListenerStates[l]; !ok {
			listeners = append(listeners, l)
		}
	}

	m.mu.Lock()
	conns := c2(m.connections, "listener", "verdict")
	seen := map[key2]bool{}
	for k := range m.connections {
		seen[k] = true
	}
	for _, l := range listeners {
		for _, vd := range verdicts {
			if !seen[key2{l, vd}] {
				conns = append(conns, v(0, "listener", l, "verdict", vd))
			}
		}
	}
	bytes := c2(m.bytes, "listener", "direction")
	for _, l := range listeners {
		for _, d := range []string{"in", "out"} {
			if _, ok := m.bytes[key2{l, d}]; !ok {
				bytes = append(bytes, v(0, "listener", l, "direction", d))
			}
		}
	}
	fams := []family{
		ctr("nfsync_proxy_connections_total", "Finished client connections by listener and verdict.", conns),
		ctr("nfsync_proxy_bytes_total", "Bytes forwarded by listener; direction in is client to server, out is server to client.", bytes),
		hist("nfsync_proxy_connection_duration_seconds", "Duration of allowed connections, by listener.", "listener", m.duration),
		hist("nfsync_proxy_backend_connect_seconds", "Time to connect to a backend server (successful connects), by backend.", "backend", m.connect),
		ctr("nfsync_proxy_backend_connect_errors_total", "Failed connect attempts to backend servers, by reason.",
			c3(m.connectErrors, "backend", "server", "reason")),
		ctr("nfsync_proxy_health_checks_total", "Backend server health checks by result.",
			c3(m.healthChecks, "backend", "server", "result")),
		ctr("nfsync_proxy_header_errors_total", "Connections closed because of a missing or invalid PROXY header, by reason.",
			c2(m.headerErrors, "listener", "reason")),
		ctr("nfsync_proxy_revoked_connections_total", "Established connections closed because the client became denied.",
			c1(m.revoked, "listener")),
		ctr("nfsync_proxy_revocation_skipped_total", "Revocations not carried out because they exceeded max_kills.",
			c1(m.revSkipped, "listener")),
		ctr("nfsync_proxy_limit_reached_total", "Times a listener stopped accepting because a connection limit was reached, by scope (listener or global); new connections wait in the accept queue.",
			c2(m.limits, "listener", "scope")),
		ctr("nfsync_proxy_dns_errors_total", "Failed DNS resolutions of backend server addresses.",
			c2(m.dnsErrors, "backend", "server")),
		ctr("nfsync_proxy_backend_queue_timeouts_total", "Connections closed after waiting timeouts.queue in a backend's queue for a server below max_connections.",
			c1(m.queueTimeouts, "backend")),
		ctr("nfsync_proxy_panics_total", "Panics recovered in connection handlers.", []series{v(float64(m.panics))}),
	}
	// Queue sizes: every current backend (0 when none waits), plus any other reported.
	var queued []series
	inConfig := map[string]bool{}
	for _, b := range g.Backends {
		inConfig[b.Name] = true
		queued = append(queued, v(float64(m.queued[b.Name]), "backend", b.Name))
	}
	for b, n := range m.queued {
		if !inConfig[b] {
			queued = append(queued, v(float64(n), "backend", b))
		}
	}
	fams = append(fams, gauge("nfsync_proxy_backend_queued", "Connections waiting in a backend's queue because every eligible server is at max_connections.", queued))
	m.mu.Unlock()

	var active []series
	for l, n := range g.Active {
		active = append(active, v(float64(n), "listener", l))
	}
	var states []series
	for l, st := range g.ListenerStates {
		for _, s := range ListenerStates {
			states = append(states, v(b2f(s == st), "listener", l, "state", s))
		}
	}
	var up []series
	for _, b := range g.Backends {
		for _, s := range b.Servers {
			up = append(up, v(b2f(s.Eligible), "backend", b.Name, "server", s.Name))
		}
	}
	fams = append(fams,
		gauge("nfsync_proxy_active_connections", "Open client connections by listener.", active),
		gauge("nfsync_proxy_listener_state", "Listener state, one-hot: enforcing, failed_closed, failed_closed_new, failed_open.", states),
		gauge("nfsync_proxy_server_up", "1 when a backend server is eligible for new connections (healthy, resolved, not draining, weight above 0).", up),
		ctr("nfsync_proxy_events_suppressed_total", "Log events dropped by the proxy's rate limits.",
			[]series{v(float64(g.EventsSuppressed))}),
		gauge("nfsync_proxy_build_info", "Proxy build information; the value is always 1.",
			[]series{v(1, "version", g.Version, "goversion", runtime.Version())}),
	)
	if !g.StartTime.IsZero() {
		fams = append(fams, gauge("nfsync_proxy_start_time_seconds", "Proxy process start time (Unix time).",
			[]series{v(unixSeconds(g.StartTime))}))
	}
	if c := g.Config; c != nil {
		fams = append(fams,
			gauge("nfsync_proxy_config_info", "The served config; the value is always 1.",
				[]series{v(1, "manifest_version", strconv.FormatInt(c.ManifestVersion, 10), "hash", c.Hash)}),
			gauge("nfsync_proxy_config_applied_timestamp_seconds", "When the served config was applied (Unix time).",
				[]series{v(unixSeconds(c.AppliedAt))}),
		)
	}
	return fams
}

// writeFamilies writes fams sorted by name. It panics on invalid or
// duplicate names (a programming error, covered by tests).
func writeFamilies(w io.Writer, fams []family) error {
	fams = slices.Clone(fams)
	slices.SortStableFunc(fams, func(a, b family) int { return strings.Compare(a.name, b.name) })
	bw := bufio.NewWriter(w)
	for i, f := range fams {
		if !metricNameRE.MatchString(f.name) {
			panic("endpoint: invalid metric name " + strconv.Quote(f.name))
		}
		if i > 0 && fams[i-1].name == f.name {
			panic("endpoint: duplicate metric " + f.name)
		}
		if f.typ == typeCounter && !strings.HasSuffix(f.name, "_total") {
			panic("endpoint: counter without _total suffix: " + f.name)
		}
		if len(f.series) == 0 {
			continue
		}
		fmt.Fprintf(bw, "# HELP %s %s\n", f.name, escapeHelp(f.help))
		fmt.Fprintf(bw, "# TYPE %s %s\n", f.name, f.typ)
		type block struct{ key, text string }
		blocks := make([]block, 0, len(f.series))
		for _, s := range f.series {
			lk := formatLabels(s.labels, "", "")
			var b strings.Builder
			if s.hist == nil {
				b.WriteString(f.name + lk + " " + formatValue(s.value) + "\n")
			} else {
				h := s.hist
				var cum uint64
				for j := range h.counts {
					cum += h.counts[j]
					le := math.Inf(1)
					if j < len(h.bounds) {
						le = h.bounds[j]
					}
					b.WriteString(f.name + "_bucket" + formatLabels(s.labels, "le", formatValue(le)) + " " +
						strconv.FormatUint(cum, 10) + "\n")
				}
				b.WriteString(f.name + "_sum" + lk + " " + formatValue(h.sum) + "\n")
				b.WriteString(f.name + "_count" + lk + " " + strconv.FormatUint(h.n, 10) + "\n")
			}
			blocks = append(blocks, block{lk, b.String()})
		}
		slices.SortFunc(blocks, func(a, b block) int { return strings.Compare(a.key, b.key) })
		for j, b := range blocks {
			if j > 0 && blocks[j-1].key == b.key {
				continue
			}
			bw.WriteString(b.text)
		}
	}
	return bw.Flush()
}

// formatLabels formats kv plus, when extraName is set, one more pair.
func formatLabels(kv []string, extraName, extraValue string) string {
	if extraName != "" {
		kv = append(slices.Clip(kv), extraName, extraValue)
	}
	if len(kv) == 0 {
		return ""
	}
	if len(kv)%2 != 0 {
		panic("endpoint: odd label list")
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < len(kv); i += 2 {
		if !labelNameRE.MatchString(kv[i]) || strings.HasPrefix(kv[i], "__") {
			panic("endpoint: invalid label name " + strconv.Quote(kv[i]))
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[i])
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(kv[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func escapeHelp(s string) string       { return helpEscaper.Replace(s) }
func escapeLabelValue(s string) string { return labelEscaper.Replace(s) }

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func unixSeconds(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }
