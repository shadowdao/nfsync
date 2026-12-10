// Package events names the structured log events the agent emits. Every
// significant log line carries an "event" attribute with one of these
// values, so log pipelines can filter and alert on them without parsing
// messages. The names are a stable interface: add new ones freely, but do
// not rename or remove one without a changelog entry. The catalogue with
// each event's fields is in docs/agent-config.md#logs.
package events

import "log/slog"

// Key is the attribute name carrying the event.
const Key = "event"

// Event names.
const (
	Start            = "start"            // agent started (version, mode, trigger)
	Stop             = "stop"             // agent stopping; kernel rules stay
	BaselineApplied  = "baseline_applied" // drop all inbound except the safe list
	LKGApplied       = "lkg_applied"      // last-known-good restored (version)
	LKGUnusable      = "lkg_unusable"     // last-known-good failed verification (err)
	KernelKept       = "kernel_kept"      // enforced kernel ruleset kept instead of the baseline
	StateSeeded      = "state_seeded"     // seed-state wrote last-known-good (version)
	ConfigApplied    = "config_applied"   // new manifest enforced and persisted (version, warnings)
	ReconcileFailed  = "reconcile_failed" // fetch, verification or apply error (err)
	SelfCheck        = "self_check"       // rollback self-check started or passed (version, result)
	Rollback         = "rollback"         // self-check failed; previous ruleset restored (version, reason)
	PolicyState      = "policy_state"     // a policy changed state (policy, from, to)
	DriftRepaired    = "drift_repaired"   // kernel table changed or removed; re-applied
	Revocation       = "revocation"       // established flows killed (trigger, counts)
	RevocationSkip   = "revocation_skipped"
	Capabilities     = "capabilities" // revocation capabilities probed at start
	ProxyApplied     = "proxy_applied"
	ProxyFailed      = "proxy_failed"
	ProxyServerState = "proxy_server_state" // a backend server went up or down (backend, server, addr, state, reason)
	ProxyConn        = "proxy_conn"         // built-in proxy: one per connection (listener, client, verdict, backend, bytes, close)
	ProxyConfig      = "proxy_config"       // built-in proxy: config applied or rejected (hash, version)
	ProxyStale       = "proxy_stale"        // built-in proxy: listener staleness state changed (listener, from, to)
	ProxyRevoke      = "proxy_revoke"       // built-in proxy: established connections closed or skipped (listener, closed)
	ProxyLimit       = "proxy_limit"        // built-in proxy: a connection limit was reached (listener, scope)
	ProxySuppressed  = "proxy_suppressed"   // built-in proxy: connection events not logged (counts by reason)
	ProxyDrain       = "proxy_drain"        // built-in proxy: stopping or upgrading; draining connections (active, timeout)
	ProxyUpgrade     = "proxy_upgrade"      // built-in proxy: binary upgrade started, done or failed (pid, err)
	Drop             = "drop"               // a packet was dropped (drop logging; rule, policy, src, dst, ports)
	DropsSuppressed  = "drops_suppressed"   // drop events not logged because of the agent-side cap (count)
)

// Attr returns the event attribute for name.
func Attr(name string) slog.Attr { return slog.String(Key, name) }
