package reconcile

// Proxy mode (spec section 14, decision D18).
//
// In mode "proxy" every enforce renders the manifest's proxy stanza into an
// HAProxy config next to the nftables ruleset. Ordering within one enforce:
//
//  1. render and validate the nftables ruleset;
//  2. render the HAProxy config and validate it (`haproxy -c` on a staged
//     copy; skipped when byte-identical to the live one);
//  3. apply the nftables ruleset (if it changed);
//  4. apply the HAProxy config: swap, reload, listener check (no-op when
//     unchanged). The applier restores its previous config on failure.
//
// A new manifest is "applied" only when both succeed. A failure in step 2
// rejects the manifest before anything changes. A failure in step 4 (after
// the nftables change) rolls the whole change back with the rollback
// machinery (rollbackLocked): the previous ruleset is re-applied, the
// manifest is not persisted, and its sha256 is remembered as rejected
// until a different manifest is published (memory only, like a failed
// rollback self-check). Keeping the new nftables rules with the old proxy
// config was rejected: the filter and proxy stanzas are written together
// (a listener's port and its filter policy, ACL lists shared with the
// filter), so half of a manifest is a state nobody reviewed.
//
// Re-enforcing the current config (each pass, e.g. for list expiry) and
// loading last-known-good never let a proxy problem touch the filter: the
// nftables ruleset is applied regardless, and the proxy error is reported
// (and /healthz stays 503 until HAProxy serves a config) and retried on the
// next pass. At boot this matters: backend DNS names may not resolve yet,
// and falling back to the baseline would block every client.

import (
	"context"
	"errors"
	"fmt"
	"github.com/shadowdao/nfsync/internal/events"

	"github.com/shadowdao/nfsync/internal/apply/haproxy"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/report"
)

// ProxyApplier puts rendered HAProxy configs in place (implemented by
// haproxy.Applier).
type ProxyApplier interface {
	// CurrentHash is the hash of the config HAProxy is pointed at ("" if
	// none).
	CurrentHash() string
	// ConfigPath is the path HAProxy must be started with.
	ConfigPath() string
	// Validate checks c without changing anything.
	Validate(ctx context.Context, c *haproxy.Config) error
	// Apply makes HAProxy serve c (no-op when unchanged). On error the
	// previous config is in place again.
	Apply(ctx context.Context, c *haproxy.Config) (haproxy.Result, error)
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

// initProxyStatus sets the initial proxy status (in New).
func (a *Agent) initProxyStatus() {
	if !a.proxyEnabled() {
		return
	}
	path := a.d.Proxy.ConfigPath()
	a.d.Reporter.Update(func(s *report.Status) {
		s.Proxy = &report.ProxyStatus{Enabled: true, ConfigPath: path}
	})
}

// renderProxy renders des's proxy stanza with the given (unexpired) lists.
// It returns nil when the agent is not in proxy mode or des has no proxy
// stanza.
func (a *Agent) renderProxy(des *desired, ls map[string]lists.List) (*haproxy.Config, error) {
	if !a.proxyEnabled() || des.manifest.Proxy == nil {
		return nil, nil
	}
	pl := make(map[string]lists.List)
	for _, l := range des.manifest.Proxy.Listeners {
		for _, n := range l.Lists() {
			pl[n] = ls[n]
		}
	}
	return haproxy.Render(haproxy.Input{Proxy: des.manifest.Proxy, Lists: pl})
}

// prepareProxy renders and validates the proxy config for des before
// anything is applied. strict reports errors; otherwise they are recorded
// in the status and nil is returned with no config (the filter is applied
// regardless).
func (a *Agent) prepareProxy(ctx context.Context, des *desired, ls map[string]lists.List, strict bool) (*haproxy.Config, error) {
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
		err := errors.New("the applied manifest has no proxy stanza; HAProxy is left as is")
		a.recordProxyError(err)
		return nil, nil
	}
	pc, err := a.renderProxy(des, ls)
	if err == nil {
		err = a.d.Proxy.Validate(ctx, pc)
	}
	if err != nil {
		err = fmt.Errorf("proxy: %w", err)
		if strict {
			return nil, err
		}
		a.recordProxyError(err)
		a.d.Log.Error("proxy config not applied", events.Attr(events.ProxyFailed), "err", err)
		return nil, nil
	}
	return pc, nil
}

// applyProxy makes HAProxy serve pc and records the outcome. A nil pc is a
// no-op.
func (a *Agent) applyProxy(ctx context.Context, des *desired, pc *haproxy.Config) error {
	if pc == nil {
		return nil
	}
	res, err := a.d.Proxy.Apply(ctx, pc)
	a.d.Reporter.ObserveProxyReloads(res.Reloads, res.ReloadErrors)
	now := a.d.Now()
	if res.Reloads > 0 {
		result := report.ProxyReloadSuccess
		if res.ReloadErrors > 0 {
			result = report.ProxyReloadError
		}
		a.d.Reporter.Update(func(s *report.Status) {
			if s.Proxy != nil {
				s.Proxy.LastReload, s.Proxy.LastReloadResult = &now, result
			}
		})
	}
	if err != nil {
		perr := &proxyError{err}
		a.recordProxyError(perr)
		return perr
	}
	listeners := make([]report.ProxyListener, len(pc.Listeners))
	for i, l := range pc.Listeners {
		listeners[i] = report.ProxyListener{Name: l.Name, Port: l.Port, Address: l.Address, Backend: l.Backend,
			AcceptProxy: l.AcceptProxy, HAProxyFiltering: l.Filtered}
	}
	section := sectionHashes(des.manifestRaw)["proxy"]
	a.d.Reporter.Update(func(s *report.Status) {
		p := s.Proxy
		if p == nil {
			return
		}
		if !p.Applied || p.ConfigHash != pc.Hash || p.AppliedAt == nil {
			p.AppliedAt = &now
			// A failure stays visible until a different config is in
			// place (re-enforcing the unchanged one does not clear it).
			p.LastError, p.LastErrorAt = "", nil
		}
		p.Applied = true
		p.ConfigVersion = des.manifest.Version
		p.SectionSHA256 = section
		p.ConfigHash = pc.Hash
		p.Listeners = listeners
	})
	if res.Changed {
		a.d.Log.Info("haproxy config applied", events.Attr(events.ProxyApplied), "version", des.manifest.Version, "hash", pc.Hash, "listeners", len(pc.Listeners))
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

// restoreProxy puts the proxy config of prev back after a rollback. With no
// previous config (rollback to the baseline) HAProxy is left as is: the
// baseline never touches HAProxy (D18).
func (a *Agent) restoreProxy(ctx context.Context, prev *desired) error {
	if !a.proxyEnabled() || prev == nil || prev.manifest.Proxy == nil {
		return nil
	}
	pc, err := a.renderProxy(prev, unexpiredLists(prev.listsByName, a.d.Now()))
	if err != nil {
		return err
	}
	if pc.Hash == a.d.Proxy.CurrentHash() {
		return nil
	}
	return a.applyProxy(ctx, prev, pc)
}
