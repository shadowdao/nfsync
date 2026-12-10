// Package report serves /healthz, /status and /metrics (spec section 11) and holds the
// agent's observable state.
package report

import (
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// DropLogStatus reports drop logging (log.drops).
type DropLogStatus struct {
	NFLOGGroup int    `json:"nflog_group"`
	Listening  bool   `json:"listening"`
	Error      string `json:"error,omitempty"`
}

// Enforcement values.
const (
	EnforcementBaseline = "baseline" // never configured: drop all except the safe list
	EnforcementClosed   = "closed"
	EnforcementOpen     = "open" // at least one policy failed open (allow_fail_open honored)
)

// PolicyStatus is the per-policy state exposed in /status.
type PolicyStatus struct {
	Name  string `json:"name"`
	State string `json:"state"` // enforcing | failed_closed | failed_closed_new | failed_open
}

// Status is the /status document.
type Status struct {
	Configured        bool              `json:"configured"`
	ConfigVersion     uint64            `json:"config_version,omitempty"`
	ManifestSHA256    string            `json:"manifest_sha256,omitempty"`
	SectionHashes     map[string]string `json:"section_hashes,omitempty"`
	AppliedAt         *time.Time        `json:"applied_at,omitempty"`
	SourceLastSuccess *time.Time        `json:"source_last_success,omitempty"`
	StaleSeconds      int64             `json:"stale_seconds"`
	Enforcement       string            `json:"enforcement"`
	LastError         string            `json:"last_error,omitempty"`
	LastErrorAt       *time.Time        `json:"last_error_at,omitempty"`
	Policies          []PolicyStatus    `json:"policies,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
	DriftEvents       uint64            `json:"drift_events"`
	Rollbacks         uint64            `json:"rollbacks"`
	LastRollback      *RollbackEvent    `json:"last_rollback,omitempty"`
	Lists             []ListStatus      `json:"lists,omitempty"`
	LastApplyMode     string            `json:"last_apply_mode,omitempty"` // full | elements | noop
	// DropLogging is set when log.drops is enabled.
	DropLogging *DropLogStatus `json:"drop_logging,omitempty"`
	// FlowsKilled and SocketsKilled are the totals of the last revocation
	// run (spec section 8), i.e. of the last apply or staleness transition
	// that newly blocked sources. Details are in Revocation.LastRun.
	FlowsKilled   uint64            `json:"flows_killed_last_apply"`
	SocketsKilled uint64            `json:"sockets_killed_last_apply"`
	Revocation    *RevocationStatus `json:"revocation,omitempty"`
	// Proxy is the state of the proxy handoff in mode "proxy" (decision
	// D18, built-in proxy). In mode "filter" it is only present, with
	// Ignored set, when the applied manifest has a proxy stanza.
	Proxy        *ProxyStatus `json:"proxy,omitempty"`
	AgentVersion string       `json:"agent_version"`
}

// ProxyStatus describes the handoff to the built-in proxy (spec section
// 14, D18; docs/design/builtin-proxy.md section 3.7).
type ProxyStatus struct {
	// Enabled is true in mode "proxy".
	Enabled bool `json:"enabled"`
	// Ignored is true in mode "filter" when the manifest has a proxy
	// stanza, which this agent does not apply.
	Ignored bool `json:"ignored,omitempty"`
	// Applied is true when the proxy has acknowledged the config.json this
	// agent process handed over for the current config (fresh or from
	// last-known-good). /healthz requires it in mode "proxy".
	Applied bool `json:"applied"`
	// ConfigVersion is the manifest version whose proxy stanza was last
	// handed over (applied, or waiting for a proxy that is not running).
	ConfigVersion uint64 `json:"config_version,omitempty"`
	// SectionSHA256 is the hash of that manifest's proxy stanza.
	SectionSHA256 string `json:"section_sha256,omitempty"`
	// ConfigHash is the sha256 of the config.json bytes handed over (the
	// hash the proxy reports in its status file).
	ConfigHash string `json:"config_hash,omitempty"`
	// HandoffPath is the config.json path.
	HandoffPath string     `json:"handoff_path,omitempty"`
	AppliedAt   *time.Time `json:"applied_at,omitempty"`
	// Listeners of the handed-over config.
	Listeners []ProxyListener `json:"listeners,omitempty"`
	// LastHandoff is the time config.json was last written, with the
	// result ("applied", "rejected" or "not_running").
	LastHandoff       *time.Time `json:"last_handoff,omitempty"`
	LastHandoffResult string     `json:"last_handoff_result,omitempty"`
	// LastError is the last proxy failure (compile, validate, write,
	// rejection, no acknowledgement); cleared when a different config is
	// acknowledged.
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
	// Process is the proxy process as reported by its status file, read
	// when /status is served.
	Process *ProxyProcess `json:"process,omitempty"`
}

// ProxyProcess describes the `nfsync proxy` process (from its untrusted
// status file).
type ProxyProcess struct {
	// Running is false when there is no status file or its heartbeat is
	// older than 10s.
	Running bool `json:"running"`
	// Reason says why the proxy counts as not running.
	Reason  string `json:"reason,omitempty"`
	PID     int    `json:"pid,omitempty"`
	Version string `json:"version,omitempty"`
	// HeartbeatAgeSeconds is the age of the last heartbeat; absent when
	// unknown.
	HeartbeatAgeSeconds *float64 `json:"heartbeat_age_seconds,omitempty"`
}

// ProxyListener is one handed-over listener.
type ProxyListener struct {
	Name    string `json:"name"`
	Port    int    `json:"port"`
	Address string `json:"address,omitempty"`
	// Mode is "udp" for UDP listeners, empty for TCP.
	Mode        string `json:"mode,omitempty"`
	Backend     string `json:"backend"`
	AcceptProxy bool   `json:"accept_proxy,omitempty"`
	// ProxyFiltering is true when the proxy enforces allow/deny lists on
	// the listener (otherwise only nftables filters its clients).
	ProxyFiltering bool `json:"proxy_filtering,omitempty"`
}

// RollbackEvent describes the last structural change the rollback timer
// reverted (spec section 9).
type RollbackEvent struct {
	At             time.Time `json:"at"`
	Version        uint64    `json:"version"`         // the rejected manifest's version
	ManifestSHA256 string    `json:"manifest_sha256"` // the rejected manifest
	Reason         string    `json:"reason"`
	// Retry is true when the same manifest will be tried again (the window
	// was interrupted by shutdown rather than failing a check).
	Retry bool `json:"retry,omitempty"`
}

// RevocationStatus describes the revocation layers (spec section 8): local
// settings, detected capabilities, and the last run.
type RevocationStatus struct {
	Enabled bool `json:"enabled"`
	// Methods is the local allow-list (revocation.methods).
	Methods   []string       `json:"methods"`
	Conntrack Capability     `json:"conntrack"`
	Sockets   Capability     `json:"sockets"`
	LastRun   *RevocationRun `json:"last_run,omitempty"`
}

// Capability is the result of probing one kill layer at startup.
type Capability struct {
	Supported bool   `json:"supported"`
	Detail    string `json:"detail,omitempty"`
}

// RevocationRun is one revocation pass after an apply.
type RevocationRun struct {
	At            time.Time `json:"at"`
	Trigger       string    `json:"trigger"` // apply | staleness
	ConfigVersion uint64    `json:"config_version"`
	DurationMS    float64   `json:"duration_ms"`
	FlowsKilled   int       `json:"flows_killed"`
	SocketsKilled int       `json:"sockets_killed"`
	// ConntrackEntries is the conntrack table size seen by this run (0 if
	// it was not read).
	ConntrackEntries int `json:"conntrack_entries,omitempty"`
	// Policies lists the policies that had flows or sockets to kill.
	Policies []PolicyRevocation `json:"policies,omitempty"`
	Errors   []string           `json:"errors,omitempty"`
}

// PolicyRevocation is one policy's part of a revocation run.
type PolicyRevocation struct {
	Name string `json:"name"`
	// Methods are the effective methods (local ∩ manifest; empty when
	// drop_established is false).
	Methods []string `json:"methods"`
	// Flows and Sockets are the candidates found; FlowsKilled and
	// SocketsKilled what was actually removed.
	Flows         int `json:"flows"`
	Sockets       int `json:"sockets"`
	FlowsKilled   int `json:"flows_killed"`
	SocketsKilled int `json:"sockets_killed"`
	// Skipped says why nothing was killed: "max_kills" or
	// "max_conntrack_percent" (blast-radius limits; Limit is the limit
	// that was exceeded). The block itself (rules) is in force regardless.
	Skipped string `json:"skipped,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

// ListStatus describes one applied list and its change in the last apply
// that changed it (prefix granularity, see lists.Diff).
type ListStatus struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	V4      int    `json:"v4_prefixes"`
	V6      int    `json:"v6_prefixes"`
	Added   int    `json:"added_last_change"`
	Removed int    `json:"removed_last_change"`
}

// Reporter holds the current Status. Safe for concurrent use.
type Reporter struct {
	mu  sync.RWMutex
	st  Status
	c   counters // cumulative, for /metrics only
	now func() time.Time
	// proxyProcess, if set, describes the proxy process when a snapshot
	// is taken (mode "proxy").
	proxyProcess func() *ProxyProcess
}

// SetProxyProcess sets the function that describes the proxy process for
// /status (proxy.process). It is called without the Reporter's lock held
// and must not call back into the Reporter.
func (r *Reporter) SetProxyProcess(f func() *ProxyProcess) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.proxyProcess = f
}

// New returns a Reporter in the baseline (never configured) state.
func New(agentVersion string) *Reporter {
	return &Reporter{st: Status{Enforcement: EnforcementBaseline, AgentVersion: agentVersion},
		c: counters{startTime: time.Now()}, now: time.Now}
}

// Update mutates the status under the lock.
func (r *Reporter) Update(f func(*Status)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.st)
}

// SetError records err (nil clears nothing; use Update to clear).
func (r *Reporter) SetError(err error) {
	if err == nil {
		return
	}
	t := r.now()
	r.Update(func(s *Status) { s.LastError = err.Error(); s.LastErrorAt = &t })
}

// Snapshot returns a copy of the status with stale_seconds computed.
func (r *Reporter) Snapshot() Status {
	r.mu.RLock()
	probe := r.proxyProcess
	r.mu.RUnlock()
	var proc *ProxyProcess
	if probe != nil {
		proc = probe()
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.st
	s.SectionHashes = cloneMap(s.SectionHashes)
	s.Policies = append([]PolicyStatus(nil), s.Policies...)
	// Free-text fields can embed URLs (source errors): credentials in them
	// are redacted here, so every path that sets them is covered.
	s.LastError = redactError(s.LastError)
	s.Warnings = redactAll(s.Warnings)
	s.Lists = append([]ListStatus(nil), s.Lists...)
	if s.LastRollback != nil {
		lr := *s.LastRollback
		lr.Reason = redactError(lr.Reason)
		s.LastRollback = &lr
	}
	if s.Revocation != nil {
		rv := *s.Revocation
		rv.Methods = append([]string(nil), rv.Methods...)
		rv.Conntrack.Detail = redactError(rv.Conntrack.Detail)
		rv.Sockets.Detail = redactError(rv.Sockets.Detail)
		if rv.LastRun != nil {
			lr := *rv.LastRun
			lr.Policies = append([]PolicyRevocation(nil), lr.Policies...)
			lr.Errors = redactAll(lr.Errors)
			rv.LastRun = &lr
		}
		s.Revocation = &rv
	}
	if s.Proxy != nil {
		p := *s.Proxy
		p.Listeners = append([]ProxyListener(nil), p.Listeners...)
		p.LastError = redactError(p.LastError)
		if p.Enabled && proc != nil {
			pp := *proc
			pp.Reason = redactError(pp.Reason)
			p.Process = &pp
		}
		s.Proxy = &p
	}
	if s.SourceLastSuccess != nil {
		s.StaleSeconds = int64(r.now().Sub(*s.SourceLastSuccess) / time.Second)
	}
	return s
}

// Healthy reports what /healthz answers with 200.
func (s Status) Healthy() bool {
	return s.Configured && (s.Proxy == nil || !s.Proxy.Enabled || s.Proxy.Applied)
}

// ProxyHealthHeader is set on a /healthz 503 caused only by the proxy.
const ProxyHealthHeader = "X-Nfsync-Unhealthy"

// Handler serves /healthz, /status and /metrics (Prometheus text format,
// see metrics.go).
//
// /healthz is 503 only when the agent has never applied a config (baseline)
// or, in mode "proxy", the proxy has not acknowledged the current config
// (spec 14: a health check passes only once the node has applied its
// config); a stale but enforced config is healthy (spec 6, "Health
// semantics"). A 503 caused only by the proxy carries the header
// ProxyHealthHeader, so the agent's own rollback self-check can tell it
// from a filter problem.
func (r *Reporter) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		s := r.Snapshot()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !s.Configured {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("baseline: never configured\n"))
			return
		}
		if p := s.Proxy; p != nil && p.Enabled && !p.Applied {
			msg := "proxy: the proxy has not acknowledged the current config"
			if p.Process != nil && !p.Process.Running {
				msg = "proxy: " + p.Process.Reason
			}
			w.Header().Set(ProxyHealthHeader, "not-applied")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(msg + "\n"))
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(r.Snapshot())
	})
	mux.HandleFunc("GET /metrics", r.serveMetrics)
	return secureHeaders(mux)
}

// secureHeaders sets headers common to every response: no MIME sniffing
// and no caching of the (changing, possibly sensitive) state. The mux only
// serves GET (and HEAD) on the three paths; anything else is 404 or 405.
func secureHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, req)
	})
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}
