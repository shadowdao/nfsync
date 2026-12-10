package reconcile

// Proxy mode (spec section 14, decision D18; built-in proxy:
// docs/design/builtin-proxy.md section 3.2).
//
// In mode "proxy" every enforce compiles the manifest's proxy stanza and
// the lists its listeners use into the handoff document (config.json) for
// the built-in proxy (`nfsync proxy`, a separate unprivileged process).
// Ordering within one enforce:
//
//  1. render and validate the nftables ruleset;
//  2. compile config.json in memory and validate it in-process (the same
//     checks the proxy runs on load) and check the handoff directory;
//  3. apply the nftables ruleset (if it changed);
//  4. hand config.json over: write it if its bytes changed, then wait up
//     to proxy.check_timeout for the proxy's status file to acknowledge
//     its hash (no-op wait when it already does).
//
// A new manifest is "applied" only when both succeed. A failure in step 2
// rejects the manifest before anything changes. In step 4:
//
//   - the proxy rejects the config, does not bind every listener, or (with
//     a live heartbeat) does not acknowledge it in time: the whole change
//     is rolled back with the rollback machinery (rollbackLocked): the
//     previous ruleset is re-applied, the previous config.json is written
//     back (with no_revoke, so the proxy closes nothing for the restore,
//     D14), the manifest is not persisted, and its sha256 is remembered as
//     rejected until a different manifest is published (memory only, like
//     a failed rollback self-check). Keeping the new nftables rules with
//     the old proxy config was rejected: the filter and proxy stanzas are
//     written together (a listener's port and its filter policy, lists
//     shared with the filter), so half of a manifest is a state nobody
//     reviewed.
//   - the proxy is not running (no status file, or a heartbeat older than
//     10s): no rollback. The file stays in place for the proxy to pick up
//     when it starts; /status shows proxy.applied false with the reason,
//     and /healthz is 503 until the proxy acknowledges. A stopped proxy
//     must not turn every new manifest into a rollback.
//
// Re-enforcing the current config (each pass) and loading last-known-good
// never let a proxy problem touch the filter: the nftables ruleset is
// applied regardless, and the proxy error is reported and retried on the
// next pass.
//
// freshness.json (the time staleness counts from, for listeners with
// max_staleness) is written on every pass, after the enforce.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/proxyhandoff"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/report"
)

// ProxyApplier hands compiled configs over to the built-in proxy
// (implemented by proxyhandoff.Applier).
type ProxyApplier interface {
	// HandoffPath is the path of config.json (for /status).
	HandoffPath() string
	// Validate checks c in-process without changing anything.
	Validate(c *handoff.Config) error
	// Apply writes c when it differs from the current config.json and
	// waits for the proxy's acknowledgement. An error means the proxy
	// rejected c, did not bind every listener, or did not acknowledge it
	// in time (or c could not be written); c is then left in place and
	// the caller restores the previous config. A proxy that is not
	// running is no error (Result.NotRunning).
	Apply(ctx context.Context, c *handoff.Config) (proxyhandoff.Result, error)
	// Remove deletes config.json (rollback with no previous config).
	Remove() error
	// WriteFreshness writes freshness.json with ref as the staleness
	// reference.
	WriteFreshness(ref time.Time) error
	// Process describes the proxy process from its status file. It may be
	// called concurrently with the other methods.
	Process() proxyhandoff.Process
}

// proxyError is a proxy failure that happened after the nftables ruleset
// was applied in the same enforce.
type proxyError struct{ err error }

func (e *proxyError) Error() string { return "proxy: " + e.err.Error() }
func (e *proxyError) Unwrap() error { return e.err }

// proxyEnabled reports whether this agent applies proxy stanzas.
func (a *Agent) proxyEnabled() bool {
	return a.d.Config.Mode == config.ModeProxy && a.d.Proxy != nil
}

// initProxyStatus sets the initial proxy status (in New) and lets /status
// describe the proxy process.
func (a *Agent) initProxyStatus() {
	if !a.proxyEnabled() {
		return
	}
	path := a.d.Proxy.HandoffPath()
	a.d.Reporter.Update(func(s *report.Status) {
		s.Proxy = &report.ProxyStatus{Enabled: true, HandoffPath: path}
	})
	p := a.d.Proxy
	a.d.Reporter.SetProxyProcess(func() *report.ProxyProcess { return reportProcess(p.Process()) })
}

func reportProcess(p proxyhandoff.Process) *report.ProxyProcess {
	out := &report.ProxyProcess{Running: p.Running, Reason: p.Reason, PID: p.PID, Version: p.Version}
	if !p.HeartbeatAt.IsZero() {
		age := p.HeartbeatAge.Round(time.Millisecond).Seconds()
		out.HeartbeatAgeSeconds = &age
	}
	return out
}

// compileProxy compiles des's proxy stanza with all of des's lists (the
// proxy enforces list expiry itself). It returns nil when the agent is not
// in proxy mode or des has no proxy stanza.
func (a *Agent) compileProxy(des *desired) (*handoff.Config, error) {
	if !a.proxyEnabled() || des.manifest.Proxy == nil {
		return nil, nil
	}
	return proxyhandoff.Compile(proxyhandoff.Input{
		Manifest:       des.manifest,
		ManifestSHA256: lists.SHA256Hex(des.manifestRaw),
		Lists:          des.listsByName,
		Local:          proxyhandoff.LocalFrom(a.d.Config),
	})
}

// prepareProxy compiles and validates the proxy config for des before
// anything is applied. strict reports errors; otherwise they are recorded
// in the status and nil is returned with no config (the filter is applied
// regardless).
func (a *Agent) prepareProxy(des *desired, strict bool) (*handoff.Config, error) {
	if !a.proxyEnabled() {
		a.d.Reporter.Update(func(s *report.Status) {
			s.Proxy = nil
			if des.manifest.Proxy != nil {
				s.Proxy = &report.ProxyStatus{Ignored: true}
			}
		})
		return nil, nil
	}
	if des.manifest.Proxy == nil {
		// Only possible for last-known-good stored before the switch to
		// proxy mode: new manifests without a proxy stanza are rejected.
		err := errors.New("the applied manifest has no proxy stanza; the proxy's config is left as is")
		a.recordProxyError(err)
		return nil, nil
	}
	pc, err := a.compileProxy(des)
	if err == nil {
		err = a.d.Proxy.Validate(pc)
	}
	if err != nil {
		err = fmt.Errorf("proxy: %w", err)
		if strict {
			return nil, err
		}
		a.recordProxyError(err)
		a.d.Log.Error("proxy config not handed over", events.Attr(events.ProxyFailed), "err", err)
		return nil, nil
	}
	return pc, nil
}

// applyProxy hands pc over to the proxy and records the outcome. A nil pc
// is a no-op.
func (a *Agent) applyProxy(ctx context.Context, des *desired, pc *handoff.Config) error {
	if pc == nil {
		return nil
	}
	res, err := a.d.Proxy.Apply(ctx, pc)
	now := a.d.Now()
	if res.Written {
		result := report.ProxyHandoffApplied
		switch {
		case err != nil:
			result = report.ProxyHandoffRejected
		case res.NotRunning != "":
			result = report.ProxyHandoffNotRunning
		}
		a.d.Reporter.ObserveProxyHandoff(result)
		a.d.Reporter.Update(func(s *report.Status) {
			if s.Proxy != nil {
				s.Proxy.LastHandoff, s.Proxy.LastHandoffResult = &now, result
			}
		})
	}
	if err != nil {
		perr := &proxyError{err}
		a.d.Reporter.Update(func(s *report.Status) {
			if s.Proxy != nil {
				s.Proxy.Applied = false
			}
		})
		a.recordProxyError(perr)
		return perr
	}
	listeners := make([]report.ProxyListener, len(pc.Proxy.Listeners))
	for i, l := range pc.Proxy.Listeners {
		listeners[i] = report.ProxyListener{Name: l.Name, Port: l.Port, Address: l.Address, Backend: l.Backend, Mode: l.Mode,
			AcceptProxy: l.AcceptProxy, ProxyFiltering: l.Filtered()}
	}
	section := sectionHashes(des.manifestRaw)["proxy"]
	wasApplied := false
	a.d.Reporter.Update(func(s *report.Status) {
		p := s.Proxy
		if p == nil {
			return
		}
		wasApplied = p.Applied && p.ConfigHash == res.Hash
		if res.Acknowledged && !wasApplied {
			p.AppliedAt = &now
			// A failure stays visible until a different config is
			// acknowledged (re-enforcing the unchanged one, or the
			// restore after a rollback, does not clear it).
			if !pc.NoRevoke {
				p.LastError, p.LastErrorAt = "", nil
			}
		}
		p.Applied = res.Acknowledged
		p.ConfigVersion = des.manifest.Version
		p.SectionSHA256 = section
		p.ConfigHash = res.Hash
		p.Listeners = listeners
	})
	switch {
	case res.Acknowledged && !wasApplied:
		a.d.Log.Info("proxy config applied", events.Attr(events.ProxyApplied), "version", des.manifest.Version,
			"hash", res.Hash, "listeners", len(pc.Proxy.Listeners), "no_revoke", pc.NoRevoke)
	case res.NotRunning != "" && res.Written:
		a.d.Log.Warn("proxy config handed over, but the proxy is not running; it applies the config when it starts",
			events.Attr(events.ProxyFailed), "version", des.manifest.Version, "hash", res.Hash, "reason", res.NotRunning)
	}
	return nil
}

func (a *Agent) recordProxyError(err error) {
	t := a.d.Now()
	a.d.Reporter.Update(func(s *report.Status) {
		if s.Proxy != nil {
			s.Proxy.LastError, s.Proxy.LastErrorAt = err.Error(), &t
		}
	})
}

// restoreProxy puts the proxy config of prev back after a rollback, with
// no_revoke set (rolled-back changes never revoke, D14). With no previous
// config (rollback to the baseline, or a previous manifest without a
// proxy stanza) config.json is removed, so a restarted proxy cannot load
// the rolled-back config; the running proxy keeps what it has in memory,
// which the restored nftables ruleset filters again.
func (a *Agent) restoreProxy(ctx context.Context, prev *desired) error {
	if !a.proxyEnabled() {
		return nil
	}
	if prev == nil || prev.manifest.Proxy == nil {
		return a.d.Proxy.Remove()
	}
	pc, err := a.compileProxy(prev)
	if err != nil {
		return err
	}
	pc.NoRevoke = true
	return a.applyProxy(ctx, prev, pc)
}

// stalenessRef is the instant staleness counts from for des (spec 6): the
// last source contact. With none since the agent started (last-known-good
// restored, source unreachable or serving only an expired manifest), it
// is the expiry of the enforced manifest once that has passed: no contact
// can have confirmed it since. Zero means not stale.
func (a *Agent) stalenessRef(des *desired, now time.Time) time.Time {
	ref := a.sourceOK
	if exp := des.manifest.Expires; ref.IsZero() && !exp.IsZero() && !exp.After(now) {
		ref = exp
	}
	return ref
}

// writeFreshness writes freshness.json for the current config (each pass).
// The proxy applies the same rule as renderInput: where the agent has no
// reference yet (no source contact, manifest not expired), the manifest's
// future expiry is written, which the proxy treats as not stale until it
// passes and counts from afterwards, exactly as the agent would.
func (a *Agent) writeFreshness() {
	if !a.proxyEnabled() || a.current == nil || a.current.manifest.Proxy == nil {
		return
	}
	ref := a.stalenessRef(a.current, a.d.Now())
	if ref.IsZero() {
		ref = a.current.manifest.Expires
	}
	if ref.IsZero() {
		return
	}
	if err := a.d.Proxy.WriteFreshness(ref); err != nil {
		err = fmt.Errorf("proxy: freshness: %w", err)
		a.recordProxyError(err)
		a.d.Log.Error("proxy freshness not written", events.Attr(events.ProxyFailed), "err", err)
	}
}
