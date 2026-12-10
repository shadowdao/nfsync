package report

// Prometheus metrics (spec section 11): GET /metrics in the text exposition
// format 0.0.4, written by hand so the static binary does not carry
// client_golang. Every value is derived from the Reporter (the single source
// of truth for /status) plus a few cumulative counters kept next to the
// Status, under the same lock.
//
// Kernel rule counters (packets/bytes per rule) are deliberately not
// exported: the applier's read-back (Current) decodes whole sets with their
// elements (tens of thousands per list) and drops counter values, so a
// scrape would either be expensive or need a new rules-only netlink read in
// the applier. See docs/agent-config.md, "Metrics".

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Reconcile results counted by IncReconcile.
const (
	ReconcileSuccess   = "success"   // a new manifest was applied
	ReconcileUnchanged = "unchanged" // the source had nothing new
	ReconcileError     = "error"     // the pass returned an error
)

// MetricsContentType is the Content-Type of GET /metrics.
const MetricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// counters are cumulative since process start. They are not part of the
// /status document.
type counters struct {
	reconcile         map[string]uint64
	lastReconcileSecs float64
	apply             map[string]uint64
	applySecondsTotal float64
	lastApplySecs     float64
	revokedFlows      uint64
	revokedSockets    uint64
	revocationSkipped map[string]uint64
	revocationRuns    uint64
	proxyHandoffs     map[string]uint64
	startTime         time.Time
	dropEvents        map[string]uint64 // by policy ("" = not a policy rule)
	dropSuppressed    uint64
	dropLost          uint64
}

// ObserveDropEvent counts a drop event that was logged. policy is the
// dropping policy, or "" for the default_inbound drop.
func (r *Reporter) ObserveDropEvent(policy string) {
	if policy == "" {
		policy = "default_inbound"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.c.dropEvents == nil {
		r.c.dropEvents = map[string]uint64{}
	}
	r.c.dropEvents[policy]++
}

// ObserveDropsSuppressed counts drop events not logged because of the
// agent-side cap (log.drops.max_events_per_second).
func (r *Reporter) ObserveDropsSuppressed(n uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.c.dropSuppressed += n
}

// ObserveDropsLost counts NFLOG receive-buffer overruns (packets the
// kernel could not deliver to the agent).
func (r *Reporter) ObserveDropsLost() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.c.dropLost++
}

// Proxy handoff results counted by ObserveProxyHandoff.
const (
	// ProxyHandoffApplied: the proxy acknowledged the config.
	ProxyHandoffApplied = "applied"
	// ProxyHandoffRejected: the proxy rejected it, did not bind every
	// listener, or did not acknowledge it within proxy.check_timeout.
	ProxyHandoffRejected = "rejected"
	// ProxyHandoffNotRunning: the proxy was not running; the config waits
	// in the handoff directory.
	ProxyHandoffNotRunning = "not_running"
)

// ObserveProxyHandoff counts one written config.json by its result.
func (r *Reporter) ObserveProxyHandoff(result string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.c.proxyHandoffs == nil {
		r.c.proxyHandoffs = map[string]uint64{}
	}
	r.c.proxyHandoffs[result]++
}

// IncReconcile counts one reconcile pass with its result (ReconcileSuccess,
// ReconcileUnchanged, ReconcileError) and duration.
func (r *Reporter) IncReconcile(result string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.c.reconcile == nil {
		r.c.reconcile = map[string]uint64{}
	}
	r.c.reconcile[result]++
	r.c.lastReconcileSecs = d.Seconds()
}

// ObserveApply counts one successful ruleset apply: mode is "full",
// "elements" or "noop" ("" counts as "full": an applier without element
// sync always replaces the table).
func (r *Reporter) ObserveApply(mode string, d time.Duration) {
	if mode == "" {
		mode = "full"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.c.apply == nil {
		r.c.apply = map[string]uint64{}
	}
	r.c.apply[mode]++
	r.c.lastApplySecs = d.Seconds()
	r.c.applySecondsTotal += d.Seconds()
}

// ObserveRevocation adds a revocation run's kills and skipped policies to
// the cumulative counters.
func (r *Reporter) ObserveRevocation(run *RevocationRun) {
	if run == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.c.revocationRuns++
	r.c.revokedFlows += uint64(max(run.FlowsKilled, 0))
	r.c.revokedSockets += uint64(max(run.SocketsKilled, 0))
	for _, p := range run.Policies {
		if p.Skipped == "" {
			continue
		}
		if r.c.revocationSkipped == nil {
			r.c.revocationSkipped = map[string]uint64{}
		}
		r.c.revocationSkipped[p.Name]++
	}
}

// metricType is a Prometheus metric type.
type metricType string

const (
	typeGauge   metricType = "gauge"
	typeCounter metricType = "counter"
)

// Sample is one series: label pairs and a value.
type sample struct {
	labels []string // name, value, name, value, ...
	value  float64
}

// family is one metric with its samples.
type family struct {
	name    string
	help    string
	typ     metricType
	samples []sample
}

var (
	metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNameRE  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// writeExposition writes families in the text format 0.0.4: families sorted
// by name, samples by their label pairs, so the output is stable. Families
// without samples are omitted. It panics on invalid names (a programming
// error, covered by tests).
func writeExposition(w io.Writer, fams []family) error {
	fams = append([]family(nil), fams...)
	sort.SliceStable(fams, func(i, j int) bool { return fams[i].name < fams[j].name })
	bw := bufio.NewWriter(w)
	for i, f := range fams {
		if !metricNameRE.MatchString(f.name) {
			panic("report: invalid metric name " + strconv.Quote(f.name))
		}
		if i > 0 && fams[i-1].name == f.name {
			panic("report: duplicate metric " + f.name)
		}
		if f.typ == typeCounter && !strings.HasSuffix(f.name, "_total") {
			panic("report: counter without _total suffix: " + f.name)
		}
		if len(f.samples) == 0 {
			continue
		}
		fmt.Fprintf(bw, "# HELP %s %s\n", f.name, escapeHelp(f.help))
		fmt.Fprintf(bw, "# TYPE %s %s\n", f.name, f.typ)
		lines := make([]string, len(f.samples))
		for k, s := range f.samples {
			lines[k] = f.name + formatLabels(s.labels) + " " + formatValue(s.value) + "\n"
		}
		sort.Strings(lines)
		for k, l := range lines {
			if k > 0 && lines[k-1] == l {
				continue
			}
			bw.WriteString(l)
		}
	}
	return bw.Flush()
}

func formatLabels(kv []string) string {
	if len(kv) == 0 {
		return ""
	}
	if len(kv)%2 != 0 {
		panic("report: odd label list")
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < len(kv); i += 2 {
		if !labelNameRE.MatchString(kv[i]) || strings.HasPrefix(kv[i], "__") {
			panic("report: invalid label name " + strconv.Quote(kv[i]))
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

// metricFamilies builds every metric from one consistent view of the state.
func (r *Reporter) metricFamilies() []family {
	r.mu.RLock()
	c := counters{
		reconcile:         cloneCounts(r.c.reconcile),
		lastReconcileSecs: r.c.lastReconcileSecs,
		apply:             cloneCounts(r.c.apply),
		applySecondsTotal: r.c.applySecondsTotal,
		lastApplySecs:     r.c.lastApplySecs,
		revokedFlows:      r.c.revokedFlows,
		revokedSockets:    r.c.revokedSockets,
		revocationSkipped: cloneCounts(r.c.revocationSkipped),
		revocationRuns:    r.c.revocationRuns,
		proxyHandoffs:     cloneCounts(r.c.proxyHandoffs),
		startTime:         r.c.startTime,
		dropEvents:        cloneCounts(r.c.dropEvents),
		dropSuppressed:    r.c.dropSuppressed,
		dropLost:          r.c.dropLost,
	}
	r.mu.RUnlock()
	s := r.Snapshot() // separate lock: counters and status may be one event apart
	now := r.now()

	g := func(name, help string, ss ...sample) family {
		return family{name: name, help: help, typ: typeGauge, samples: ss}
	}
	ctr := func(name, help string, ss ...sample) family {
		return family{name: name, help: help, typ: typeCounter, samples: ss}
	}
	v := func(x float64, labels ...string) sample { return sample{labels: labels, value: x} }
	opt := func(t *time.Time) []sample {
		if t == nil {
			return nil
		}
		return []sample{v(unixSeconds(*t))}
	}
	counts := func(m map[string]uint64, label string, always ...string) []sample {
		var out []sample
		seen := map[string]bool{}
		for _, k := range always {
			seen[k] = true
			out = append(out, v(float64(m[k]), label, k))
		}
		for k, n := range m {
			if !seen[k] {
				out = append(out, v(float64(n), label, k))
			}
		}
		return out
	}

	fams := []family{
		g("nfsync_build_info", "Agent build information; the value is always 1.",
			v(1, "version", s.AgentVersion, "goversion", runtime.Version())),
		g("nfsync_configured", "1 when a config (fresh or last-known-good) is enforced, 0 in the baseline state.",
			v(b2f(s.Configured))),
		g("nfsync_warnings", "Number of warnings for the applied config.", v(float64(len(s.Warnings)))),
		g("nfsync_last_reconcile_duration_seconds", "Duration of the last reconcile pass.", v(c.lastReconcileSecs)),
		g("nfsync_apply_duration_seconds", "Duration of the last successful ruleset apply.", v(c.lastApplySecs)),
		ctr("nfsync_apply_seconds_total", "Total time spent in successful ruleset applies.", v(c.applySecondsTotal)),
		ctr("nfsync_reconcile_total", "Reconcile passes by result.",
			counts(c.reconcile, "result", ReconcileSuccess, ReconcileUnchanged, ReconcileError)...),
		ctr("nfsync_apply_total", "Successful ruleset applies by path taken.",
			counts(c.apply, "mode", "full", "elements", "noop")...),
		ctr("nfsync_rollbacks_total", "Changes reverted by the rollback timer or after a failed proxy apply.", v(float64(s.Rollbacks))),
		ctr("nfsync_drift_events_total", "Times the kernel table was found changed or missing and re-applied.",
			v(float64(s.DriftEvents))),
		ctr("nfsync_revocation_runs_total", "Revocation runs (after applies that newly blocked sources).",
			v(float64(c.revocationRuns))),
		ctr("nfsync_revoked_flows_total", "Conntrack entries removed by revocation.", v(float64(c.revokedFlows))),
		ctr("nfsync_revoked_sockets_total", "TCP sockets destroyed by revocation.", v(float64(c.revokedSockets))),
		ctr("nfsync_revocation_skipped_total", "Revocation runs in which a policy's kills were skipped by a blast-radius limit.",
			counts(c.revocationSkipped, "policy")...),
		ctr("nfsync_drop_events_total", "Dropped packets logged as drop events (log.drops), by policy; default_inbound for the final drop.",
			counts(c.dropEvents, "policy")...),
		ctr("nfsync_drop_events_suppressed_total", "Drop events not logged because of log.drops.max_events_per_second.",
			v(float64(c.dropSuppressed))),
		ctr("nfsync_drop_log_overruns_total", "NFLOG receive-buffer overruns: logged packets the kernel could not deliver to the agent.",
			v(float64(c.dropLost))),
		g("nfsync_config_applied_timestamp_seconds", "When the current config version was first enforced (Unix time).",
			opt(s.AppliedAt)...),
		g("nfsync_source_last_success_timestamp_seconds", "Last successful contact with the config source (Unix time).",
			opt(s.SourceLastSuccess)...),
		g("nfsync_last_error_timestamp_seconds", "When the current last_error was recorded (Unix time); absent when there is none.",
			opt(s.LastErrorAt)...),
	}
	if !c.startTime.IsZero() {
		fams = append(fams, g("nfsync_start_time_seconds", "Agent start time (Unix time).", v(unixSeconds(c.startTime))))
	}
	if s.Configured {
		fams = append(fams, g("nfsync_config_version", "Version of the enforced config.", v(float64(s.ConfigVersion))))
	}
	if s.SourceLastSuccess != nil {
		fams = append(fams, g("nfsync_stale_seconds", "Seconds since the last successful contact with the config source.",
			v(math.Max(0, now.Sub(*s.SourceLastSuccess).Seconds()))))
	}
	var enf []sample
	for _, m := range []string{EnforcementClosed, EnforcementOpen, EnforcementBaseline} {
		enf = append(enf, v(b2f(s.Enforcement == m), "mode", m))
	}
	fams = append(fams, g("nfsync_enforcement", "Enforcement mode, one-hot: closed, open (a policy failed open) or baseline.", enf...))

	var pol []sample
	for _, p := range s.Policies {
		for _, st := range []string{"enforcing", "failed_closed", "failed_closed_new", "failed_open"} {
			pol = append(pol, v(b2f(p.State == st), "policy", p.Name, "state", st))
		}
	}
	fams = append(fams, g("nfsync_policy_state", "Per-policy state, one-hot: enforcing, failed_closed, failed_closed_new, failed_open.", pol...))

	var lp []sample
	for _, l := range s.Lists {
		lp = append(lp, v(float64(l.V4), "list", l.Name, "family", "ipv4"), v(float64(l.V6), "list", l.Name, "family", "ipv6"))
	}
	fams = append(fams, g("nfsync_list_prefixes", "Prefixes in each applied list, by address family.", lp...))

	if p := s.Proxy; p != nil && p.Enabled {
		fams = append(fams,
			g("nfsync_proxy_applied", "1 when the proxy has acknowledged the config handed over by the agent (mode proxy).", v(b2f(p.Applied))),
			g("nfsync_proxy_listeners", "Listeners in the config handed over to the proxy.", v(float64(len(p.Listeners)))),
			ctr("nfsync_proxy_handoff_total", "Configs handed over to the proxy (config.json written), by result.",
				counts(c.proxyHandoffs, "result", ProxyHandoffApplied, ProxyHandoffRejected, ProxyHandoffNotRunning)...),
			g("nfsync_proxy_last_handoff_timestamp_seconds", "Time config.json was last written for the proxy (Unix time).",
				opt(p.LastHandoff)...),
			g("nfsync_proxy_last_error_timestamp_seconds", "When the current proxy last_error was recorded (Unix time); absent when there is none.",
				opt(p.LastErrorAt)...),
		)
		if p.Applied {
			fams = append(fams, g("nfsync_proxy_config_version", "Manifest version whose proxy stanza the proxy serves.",
				v(float64(p.ConfigVersion))))
		}
	}
	if rv := s.Revocation; rv != nil {
		fams = append(fams, g("nfsync_revocation_capability",
			"1 when a revocation kill layer is enabled and supported on this host (probed at startup).",
			v(b2f(rv.Enabled && rv.Conntrack.Supported), "method", "conntrack"),
			v(b2f(rv.Enabled && rv.Sockets.Supported), "method", "sockets")))
	}
	return fams
}

func cloneCounts(m map[string]uint64) map[string]uint64 {
	c := make(map[string]uint64, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// WriteMetrics writes the current metrics in the text exposition format.
func (r *Reporter) WriteMetrics(w io.Writer) error {
	return writeExposition(w, r.metricFamilies())
}

func (r *Reporter) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", MetricsContentType)
	r.WriteMetrics(w)
}
