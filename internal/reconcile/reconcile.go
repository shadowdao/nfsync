// Package reconcile runs the agent's core loop (spec section 3):
//
//	fetch → verify signature → verify list hashes → validate → render →
//	atomic apply → persist last-known-good → report
//
// Every trigger calls Agent.Reconcile. Nothing in this package loosens
// enforcement on error: a rejected manifest leaves the running ruleset as is.
package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shadowdao/nfsync/internal/events"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/apply"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/revoke"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/state"
)

// SignatureSuffix is appended to the manifest name to find its signature.
const SignatureSuffix = ".sig"

// Deps are the agent's collaborators.
type Deps struct {
	Config *config.AgentConfig
	Source source.Source // may be nil for apply-baseline
	// ListSource opens the source for a list's `source` override (spec 4.4).
	// Nil means overrides are not supported and such lists are rejected.
	ListSource func(ctx context.Context, override string) (source.Source, error)
	Applier    apply.Applier
	Store      *state.Store
	Verifier   *sign.Verifier
	Reporter   *report.Reporter
	Log        *slog.Logger
	Now        func() time.Time
	// HealthCheck, if set, is one of the rollback self-checks (spec 9): the
	// daemon wires it to GET /healthz on its own listen address. Nil skips
	// it (tests, run --once). It must not call into the Agent.
	HealthCheck func(ctx context.Context) error
	// Revoker, if set, kills established flows of newly blocked sources
	// after an apply (spec section 8). Nil: rules only.
	Revoker Revoker
	// Proxy, if set and Config.Mode is "proxy", applies the manifest's
	// proxy stanza to HAProxy (spec 14, D18; see proxy.go). Nil (e.g.
	// apply-baseline) leaves HAProxy alone.
	Proxy ProxyApplier
}

// Revoker is the revocation layer (implemented by revoke.Revoker).
type Revoker interface {
	Run(ctx context.Context, oldState, newState *revoke.View, trigger string) *report.RevocationRun
	Status() report.RevocationStatus
}

// Agent holds the in-memory view of what is applied.
type Agent struct {
	d Deps

	mu           sync.Mutex
	manifestETag string
	// etagVersion and etagExpires describe the manifest manifestETag
	// belongs to: a source that keeps serving it (unchanged, 304) is only
	// counted as contact until it expires (see confirmSource).
	etagVersion uint64
	etagExpires time.Time
	current     *desired    // last successfully applied desired state (nil = baseline)
	applied     *ir.Ruleset // last ruleset written to the kernel
	generation  uint64
	sourceOK    time.Time // last successful contact with the source
	lastSizes   map[string]int
	listStatus  map[string]report.ListStatus // by list name, from the last apply
	view        *appliedView                 // what a.applied enforces, for revocation (nil = baseline)

	// rejected holds manifests (sha256 of their bytes) that failed the
	// rollback self-check; they are not applied again. Memory only: a
	// restart retries each once.
	rejected map[string]rejection
	// revertTo is a rollback target whose apply failed; Reconcile retries it.
	revertTo *ir.Ruleset
	// policyStates is the last logged state per policy, so policy_state
	// events are emitted on transitions only.
	policyStates map[string]string
}

// desired is a verified, validated manifest with its list contents.
type desired struct {
	manifest    *config.Manifest
	manifestRaw []byte
	sigRaw      []byte
	listsByName map[string]lists.List
	shaByName   map[string]string
	listsBySHA  map[string][]byte
	warnings    []string
}

// New returns an Agent. It does not touch the kernel.
func New(d Deps) *Agent {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	a := &Agent{d: d}
	a.initProxyStatus()
	return a
}

func (a *Agent) manifestName() string {
	if n := a.d.Config.Source.Manifest; n != "" {
		return n
	}
	return "config.json"
}

// ApplyBaseline loads drop-all-inbound plus the safe list as one atomic
// transaction (spec section 7, step 1).
func (a *Agent) ApplyBaseline(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	rs, err := render.Baseline(a.d.Config.TableName, a.d.Config.SafeList)
	if err != nil {
		return fmt.Errorf("render baseline: %w", err)
	}
	if err := a.applyLocked(ctx, rs); err != nil {
		return fmt.Errorf("apply baseline: %w", err)
	}
	a.current = nil
	a.view = nil
	a.d.Reporter.Update(func(s *report.Status) {
		s.Configured = false
		s.Enforcement = report.EnforcementBaseline
	})
	return nil
}

// KeepKernelRuleset adopts the ruleset already in the kernel instead of the
// baseline, for a daemon restart that finds last-known-good unusable (issue
// #1): replacing enforced rules with the baseline would cut traffic the
// running config allows. It does so only if the configured table exists and
// carries exactly the safe list of the current local config (which may have
// changed since the table was written); otherwise it returns false and the
// caller applies the baseline. The kept ruleset is guarded against drift
// like any other; the agent reports itself unconfigured (no verified
// manifest) until a valid manifest arrives.
func (a *Agent) KeepKernelRuleset(ctx context.Context, cause error) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur, err := a.d.Applier.Current(ctx)
	if err != nil {
		return false, fmt.Errorf("read current ruleset: %w", err)
	}
	if cur == nil {
		return false, nil
	}
	base, err := render.Baseline(a.d.Config.TableName, a.d.Config.SafeList)
	if err != nil {
		return false, fmt.Errorf("render baseline: %w", err)
	}
	if fingerprint(cur) == fingerprint(base) {
		return false, nil // already the baseline (e.g. from nfsync-baseline.service)
	}
	if !sameSafeList(base, cur) {
		a.d.Log.Warn("kernel ruleset does not match the local safe list; not keeping it", events.Attr(events.LKGUnusable))
		return false, nil
	}
	a.applied = cur
	a.current = nil
	a.view = nil
	a.d.Reporter.Update(func(s *report.Status) {
		s.Configured = false
		s.Enforcement = report.EnforcementClosed
	})
	a.d.Reporter.SetError(fmt.Errorf("%w; keeping the ruleset already in the kernel until a valid manifest arrives", cause))
	return true, nil
}

// SeedState fetches and fully verifies the current manifest and its lists
// (signature, hashes, environment, expiry, validation) and saves them as
// the last-known-good bundle, without touching the kernel or HAProxy
// (`nfsync seed-state`, issue #1). Baking the result into a machine image
// lets a new instance boot into the published policy, and gives its
// anti-rollback state a starting version, even if the source is down when
// it starts. It refuses to overwrite a stored bundle with a lower version.
func (a *Agent) SeedState(ctx context.Context) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.d.Source == nil {
		return 0, errors.New("no source configured")
	}
	name := a.manifestName()
	data, _, _, err := source.FetchMax(ctx, a.d.Source, name, "", config.MaxManifestSize)
	if err != nil {
		return 0, fmt.Errorf("fetch %s: %w", name, err)
	}
	sig, _, _, err := source.FetchMax(ctx, a.d.Source, name+SignatureSuffix, "", sign.MaxSignatureFileSize)
	if err != nil {
		return 0, fmt.Errorf("fetch %s%s: %w", name, SignatureSuffix, err)
	}
	des, err := a.verifyNew(ctx, data, sig)
	if err != nil {
		return 0, err
	}
	// The rendered ruleset must be valid too (the kernel is not touched).
	in, _, _ := a.renderInput(des)
	if _, err := render.Render(in); err != nil {
		return 0, fmt.Errorf("render: %w", err)
	}
	if err := a.d.Store.Save(state.Bundle{
		Manifest:    des.manifestRaw,
		Signature:   des.sigRaw,
		Lists:       des.listsBySHA,
		Version:     des.manifest.Version,
		Environment: des.manifest.Environment,
		Generation:  1,
		AppliedAt:   a.d.Now(),
	}); err != nil {
		return 0, fmt.Errorf("save: %w", err)
	}
	return des.manifest.Version, nil
}

// LoadLastKnownGood applies the persisted bundle, if any (decision D8).
// The signature, list hashes and environment are re-verified; expiry is not
// enforced (staleness is handled by max_staleness). The version is accepted
// as is. It returns state.ErrNotFound when nothing is stored.
func (a *Agent) LoadLastKnownGood(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	b, err := a.d.Store.Load()
	if err != nil {
		return err
	}
	des, err := a.verifyBundle(b)
	if err != nil {
		return fmt.Errorf("last-known-good: %w", err)
	}
	if err := a.enforceLocked(ctx, des, false); err != nil {
		var perr *proxyError
		if !errors.As(err, &perr) {
			return fmt.Errorf("last-known-good: %w", err)
		}
		// The filter is enforced; HAProxy is retried on the next pass.
		a.d.Log.Error("last-known-good: proxy config not applied", events.Attr(events.ProxyFailed), "err", err)
		a.d.Reporter.SetError(err)
	}
	a.generation = b.Generation
	a.d.Log.Info("applied last-known-good", events.Attr(events.LKGApplied), "version", des.manifest.Version)
	return nil
}

// Reconcile runs one pass. Errors are also recorded in the reporter.
func (a *Agent) Reconcile(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	start, gen := time.Now(), a.generation
	err := a.reconcilePass(ctx)
	// The generation advances exactly when a new manifest was applied.
	result := report.ReconcileUnchanged
	switch {
	case err != nil:
		result = report.ReconcileError
	case a.generation != gen:
		result = report.ReconcileSuccess
	}
	a.d.Reporter.IncReconcile(result, time.Since(start))
	return err
}

func (a *Agent) reconcilePass(ctx context.Context) error {
	if a.revertTo != nil {
		if err := a.applyLocked(ctx, a.revertTo); err != nil {
			err = fmt.Errorf("rollback: re-apply previous ruleset: %w", err)
			a.d.Log.Error("reconcile failed", events.Attr(events.Rollback), "result", "revert_failed", "err", err)
			a.d.Reporter.SetError(err)
			return err
		}
		a.revertTo = nil
		a.d.Log.Info("rollback: previous ruleset restored", events.Attr(events.Rollback), "result", "restored")
	}
	err := a.reconcileLocked(ctx)
	if err != nil {
		// Fetch errors can embed source URLs (query strings, user names).
		a.d.Log.Error("reconcile failed", events.Attr(events.ReconcileFailed), "err", report.Redact(err.Error()))
		a.d.Reporter.SetError(err)
	}
	// Staleness may have changed policy states even when nothing new arrived.
	// Skipped when shutting down.
	if a.current != nil && ctx.Err() == nil {
		before := a.view
		if serr := a.enforceLocked(ctx, a.current, false); serr != nil {
			a.d.Log.Error("re-enforce failed", events.Attr(events.ReconcileFailed), "err", serr)
			a.d.Reporter.SetError(serr)
			if err == nil {
				err = serr
			}
		} else {
			// e.g. a policy failing closed (never one failing open).
			a.revokeLocked(ctx, before, revoke.TriggerStaleness)
		}
	}
	return err
}

func (a *Agent) reconcileLocked(ctx context.Context) error {
	if a.d.Source == nil {
		return errors.New("no source configured")
	}
	name := a.manifestName()
	// The manifest and signature are not verified yet: fetch them with
	// their own small limits, not the per-object limit meant for lists.
	data, etag, changed, err := source.FetchMax(ctx, a.d.Source, name, a.manifestETag, config.MaxManifestSize)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", name, err)
	}
	if !changed && a.current != nil {
		return a.confirmSource(a.etagVersion, a.etagExpires)
	}
	if !changed {
		// Conditional fetch said unchanged but we have nothing applied:
		// fetch unconditionally.
		if data, etag, _, err = source.FetchMax(ctx, a.d.Source, name, "", config.MaxManifestSize); err != nil {
			return fmt.Errorf("fetch %s: %w", name, err)
		}
	}
	sig, _, _, err := source.FetchMax(ctx, a.d.Source, name+SignatureSuffix, "", sign.MaxSignatureFileSize)
	if err != nil {
		return fmt.Errorf("fetch %s%s: %w", name, SignatureSuffix, err)
	}
	if _, verr := a.d.Verifier.Verify(data, sig); verr != nil {
		// The manifest and signature are two reads: a publish between them
		// (a torn read) pairs one version's manifest with another's
		// signature. Read both once more before reporting a bad signature;
		// verifyNew below checks whatever this ends with.
		if d2, e2, _, err := source.FetchMax(ctx, a.d.Source, name, "", config.MaxManifestSize); err == nil {
			if s2, _, _, err := source.FetchMax(ctx, a.d.Source, name+SignatureSuffix, "", sign.MaxSignatureFileSize); err == nil {
				data, etag, sig = d2, e2, s2
			}
		}
	}
	if a.current != nil && bytes.Equal(data, a.current.manifestRaw) && bytes.Equal(sig, a.current.sigRaw) {
		m := a.current.manifest
		a.setETag(etag, m.Version, m.Expires)
		return a.confirmSource(m.Version, m.Expires)
	}

	sha := lists.SHA256Hex(data)
	if r, ok := a.rejected[sha]; ok {
		// Remember the ETag so an unchanged source stays a cheap no-op;
		// the rollback stays visible in last_error and last_rollback.
		a.setETag(etag, r.version, r.expires)
		rerr := fmt.Errorf("manifest version %d (sha256 %s) was rolled back at %s (%s); waiting for a new manifest",
			r.version, sha, r.at.Format(time.RFC3339), r.reason)
		if err := a.confirmSource(r.version, r.expires); err != nil {
			return fmt.Errorf("%v; %w", err, rerr)
		}
		return rerr
	}

	des, err := a.verifyNew(ctx, data, sig)
	if err != nil {
		return err
	}
	a.markSourceOK()
	prev := a.saveLocked()
	if err := a.enforceLocked(ctx, des, true); err != nil {
		var perr *proxyError
		if errors.As(err, &perr) {
			// HAProxy restored its previous config; undo the nftables
			// side too, so neither half of the manifest stays (D18).
			return a.rollbackLocked(ctx, prev, des, sha, etag, err)
		}
		return err
	}
	if w := a.rollbackWindow(); w > 0 && a.needsSelfCheck(prev.applied) {
		a.d.Log.Info("change applied; running self-check", events.Attr(events.SelfCheck), "result", "started", "version", des.manifest.Version, "window", w)
		if err := a.selfCheck(ctx, des.manifest.Version, w); err != nil {
			return a.rollbackLocked(ctx, prev, des, sha, etag, err)
		}
		a.d.Log.Info("self-check passed", events.Attr(events.SelfCheck), "result", "passed", "version", des.manifest.Version)
	}
	// Revocation runs once the change is final: right after an element-only
	// apply, after the rollback window for a structural one (spec 8, 9).
	a.revokeLocked(ctx, prev.view, revoke.TriggerApply)
	a.generation++
	if err := a.d.Store.Save(state.Bundle{
		Manifest:    des.manifestRaw,
		Signature:   des.sigRaw,
		Lists:       des.listsBySHA,
		Version:     des.manifest.Version,
		Environment: des.manifest.Environment,
		Generation:  a.generation,
		AppliedAt:   a.d.Now(),
	}); err != nil {
		// Enforcement is already correct; only persistence failed.
		return fmt.Errorf("persist last-known-good: %w", err)
	}
	keep := make([]string, 0, len(des.listsBySHA))
	for h := range des.listsBySHA {
		keep = append(keep, h)
	}
	if err := a.d.Store.PruneLists(keep); err != nil {
		a.d.Log.Warn("prune list cache", "err", err)
	}
	a.setETag(etag, des.manifest.Version, des.manifest.Expires)
	a.d.Reporter.Update(func(s *report.Status) { s.LastError = ""; s.LastErrorAt = nil })
	a.d.Log.Info("applied config", events.Attr(events.ConfigApplied), "version", des.manifest.Version, "warnings", len(des.warnings))
	return nil
}

// setETag remembers the ETag of the manifest the source serves, with that
// manifest's version and expiry.
func (a *Agent) setETag(etag string, version uint64, expires time.Time) {
	a.manifestETag, a.etagVersion, a.etagExpires = etag, version, expires
}

// confirmSource is called when the source still serves a manifest that is
// already known (unchanged, 304, the same bytes, or a rejected one), with
// that manifest's version and expiry. It counts as source contact for
// max_staleness only while the manifest has not expired. Otherwise whoever
// controls the source (or the path to it) could keep serving the current
// manifest, or answer 304, after its expires and so freeze the agent on it
// indefinitely without it ever becoming stale. A new manifest is refused
// once expired (ValidateManifest), so an expired one being re-confirmed is
// treated the same: no contact, and an error in last_error.
func (a *Agent) confirmSource(version uint64, expires time.Time) error {
	if !expires.After(a.d.Now()) {
		return fmt.Errorf("source serves an expired manifest (version %d expired at %s); not counted as source contact, so max_staleness applies",
			version, expires.UTC().Format(time.RFC3339))
	}
	a.markSourceOK()
	return nil
}

func (a *Agent) markSourceOK() {
	t := a.d.Now()
	a.sourceOK = t
	a.d.Reporter.Update(func(s *report.Status) { s.SourceLastSuccess = &t })
}

// SourceContact records a successful contact with the source that fetched
// nothing (the watch trigger's blocking query reporting no change). It
// counts for staleness only when etag is the ETag of the manifest last
// fetched and accepted, i.e. the source still serves what is enforced; an
// unchanged but rejected manifest does not refresh it, nor does one whose
// expires has passed (see confirmSource; the next reconcile pass reports
// it). It reports whether the contact was recorded.
func (a *Agent) SourceContact(etag string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil || etag == "" || etag != a.manifestETag {
		return false
	}
	return a.confirmSource(a.etagVersion, a.etagExpires) == nil
}

// verifyNew verifies a freshly fetched manifest: signature first (before any
// parsing), then strict parse, semantic validation, anti-rollback, list
// download and hash verification, and list-size checks.
func (a *Agent) verifyNew(ctx context.Context, data, sig []byte) (*desired, error) {
	if _, err := a.d.Verifier.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	m, err := config.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if a.d.Config.Mode == config.ModeProxy && m.Proxy == nil {
		return nil, errors.New("manifest: proxy: the agent is in mode \"proxy\" but the manifest has no proxy stanza")
	}
	warnings, err := config.ValidateManifest(m, config.ValidateOptions{
		Environment:   a.d.Config.Environment,
		Now:           a.d.Now(),
		AllowFailOpen: a.d.Config.AllowFailOpen,
	})
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	last, haveLast, err := a.d.Store.LastApplied()
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	next := state.Applied{Version: m.Version, ManifestSHA256: lists.SHA256Hex(data)}
	if err := state.CheckVersion(last, haveLast, next, a.d.Config.ForceVersion); err != nil {
		return nil, err
	}
	des := &desired{manifest: m, manifestRaw: data, sigRaw: sig, warnings: warnings,
		listsByName: map[string]lists.List{}, listsBySHA: map[string][]byte{}}
	if m.Filter != nil {
		for _, name := range sortedKeys(m.Filter.Lists) {
			ref := m.Filter.Lists[name]
			raw, err := a.listBytes(ctx, name, ref)
			if err != nil {
				return nil, err
			}
			if err := des.addList(name, ref.SHA256, raw); err != nil {
				return nil, err
			}
		}
	}
	if err := a.checkLists(des); err != nil {
		return nil, err
	}
	return des, nil
}

// verifyBundle re-verifies a persisted bundle (D8): signature, strict parse,
// environment, list hashes. Expiry and anti-rollback are not applied.
func (a *Agent) verifyBundle(b *state.Bundle) (*desired, error) {
	if _, err := a.d.Verifier.Verify(b.Manifest, b.Signature); err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	m, err := config.ParseManifest(b.Manifest)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	warnings, err := config.ValidateManifest(m, config.ValidateOptions{
		Environment:   a.d.Config.Environment,
		AllowFailOpen: a.d.Config.AllowFailOpen,
	})
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	des := &desired{manifest: m, manifestRaw: b.Manifest, sigRaw: b.Signature, warnings: warnings,
		listsByName: map[string]lists.List{}, listsBySHA: map[string][]byte{}}
	if m.Filter != nil {
		for _, name := range sortedKeys(m.Filter.Lists) {
			ref := m.Filter.Lists[name]
			raw, ok := b.Lists[ref.SHA256]
			if !ok {
				return nil, fmt.Errorf("list %q (%s) missing from stored bundle", name, ref.SHA256)
			}
			if err := des.addList(name, ref.SHA256, raw); err != nil {
				return nil, err
			}
		}
	}
	return des, nil
}

func (d *desired) addList(name, sha string, raw []byte) error {
	if got := lists.SHA256Hex(raw); got != sha {
		return fmt.Errorf("list %q: sha256 %s does not match manifest %s", name, got, sha)
	}
	l, warns, err := lists.Parse(name, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("list %q: %w", name, err)
	}
	for _, w := range warns {
		d.warnings = append(d.warnings, w.String())
	}
	d.listsByName[name] = l
	if d.shaByName == nil {
		d.shaByName = map[string]string{}
	}
	d.shaByName[name] = sha
	d.listsBySHA[sha] = raw
	return nil
}

// listBytes returns a list's content from the local cache or the source,
// verifying its hash before caching (spec 4.4).
func (a *Agent) listBytes(ctx context.Context, name string, ref config.ListRef) ([]byte, error) {
	src := a.d.Source
	if ref.Source != "" {
		if err := a.checkOverride(ref.Source); err != nil {
			return nil, fmt.Errorf("list %q: %w", name, err)
		}
		if a.d.ListSource == nil {
			return nil, fmt.Errorf("list %q: per-list source overrides are not supported", name)
		}
		var err error
		if src, err = a.d.ListSource(ctx, ref.Source); err != nil {
			return nil, fmt.Errorf("list %q source: %w", name, err)
		}
	}
	if b, err := a.d.Store.GetList(ref.SHA256); err == nil {
		return b, nil
	} else if !errors.Is(err, state.ErrNotFound) && !errors.Is(err, state.ErrCorrupt) {
		return nil, fmt.Errorf("list %q cache: %w", name, err)
	}
	b, _, _, err := src.Fetch(ctx, ref.Ref, "")
	if err != nil {
		return nil, fmt.Errorf("fetch list %q: %w", name, err)
	}
	if got := lists.SHA256Hex(b); got != ref.SHA256 {
		return nil, fmt.Errorf("list %q: downloaded sha256 %s does not match manifest %s", name, got, ref.SHA256)
	}
	if err := a.d.Store.PutList(ref.SHA256, b); err != nil {
		a.d.Log.Warn("cache list", "list", name, "err", err)
	}
	return b, nil
}

// checkLists runs the content-dependent validators (spec 5): empty or
// shrunken allow lists are rejected, deny-all entries warned about.
func (a *Agent) checkLists(des *desired) error {
	m := des.manifest
	if m.Filter == nil {
		return nil
	}
	// Sizes count only entries not yet expired, so an allow list whose
	// entries have all expired is rejected as empty (lockout) like any other.
	now := a.d.Now()
	sizes := make(map[string]int, len(des.listsByName))
	for name, l := range des.listsByName {
		sizes[name] = l.Unexpired(now).Len()
		des.warnings = append(des.warnings, config.WarnDenyAll(m, name, lists.ContainsDefaultRoute(l))...)
	}
	des.warnings = append(des.warnings, safeListConflicts(m, des.listsByName, a.d.Config.SafeList)...)
	shrink := 50
	if p := a.d.Config.AllowlistShrinkPercent; p != nil {
		shrink = *p
	}
	if err := config.ValidateListSizes(m, sizes, a.lastSizes, shrink); err != nil {
		return err
	}
	return nil
}

// enforceLocked renders des with the current policy states (staleness) and
// applies it if it differs from what the kernel has. In proxy mode it then
// applies des's proxy stanza (see proxy.go). With strict, a proxy config
// that does not render or validate is an error before anything is applied;
// otherwise it is only reported and the filter is applied anyway. A proxy
// failure after the ruleset was applied is returned as *proxyError, with
// des already current.
func (a *Agent) enforceLocked(ctx context.Context, des *desired, strict bool) error {
	in, statuses, enforcement := a.renderInput(des)
	rs, err := render.Render(in)
	if err != nil {
		return fmt.Errorf("render: %w", err)
	}
	if err := a.d.Applier.Validate(ctx, rs); err != nil {
		return fmt.Errorf("validate ruleset: %w", err)
	}
	pc, err := a.prepareProxy(ctx, des, in.Lists, strict)
	if err != nil {
		return err
	}
	if !sameRuleset(a.applied, rs) {
		if err := a.applyLocked(ctx, rs); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
	}
	listStats := a.listStats(des) // before a.current moves to des
	a.current = des
	a.view = newAppliedView(in, des)
	sizes := make(map[string]int, len(des.listsByName))
	for n, l := range des.listsByName {
		sizes[n] = l.Len()
	}
	a.lastSizes = sizes
	mode := ""
	if m, ok := a.d.Applier.(interface{ LastApplyMode() string }); ok {
		mode = m.LastApplyMode()
	}
	now := a.d.Now()
	a.d.Reporter.Update(func(s *report.Status) {
		if !s.Configured || s.ConfigVersion != des.manifest.Version || s.AppliedAt == nil {
			s.AppliedAt = &now
		}
		s.Configured = true
		s.ConfigVersion = des.manifest.Version
		s.ManifestSHA256 = lists.SHA256Hex(des.manifestRaw)
		s.SectionHashes = sectionHashes(des.manifestRaw)
		s.Enforcement = enforcement
		s.Policies = statuses
		s.Warnings = des.warnings
		s.Lists = listStats
		if mode != "" {
			s.LastApplyMode = mode
		}
	})
	a.logPolicyTransitions(statuses)
	return a.applyProxy(ctx, des, pc)
}

// logPolicyTransitions emits a policy_state event for each policy whose
// state changed since the last enforced config (and for a new policy that
// does not start out enforcing). A policy failing open is logged loudly.
func (a *Agent) logPolicyTransitions(statuses []report.PolicyStatus) {
	next := make(map[string]string, len(statuses))
	for _, st := range statuses {
		next[st.Name] = st.State
		from, known := a.policyStates[st.Name]
		if !known {
			from = "enforcing"
		}
		if from == st.State {
			continue
		}
		msg, level := "policy state changed", slog.LevelInfo
		switch st.State {
		case "failed_open":
			msg, level = "POLICY FAILED OPEN: max_staleness exceeded", slog.LevelWarn
		case "failed_closed", "failed_closed_new":
			msg, level = "policy failed closed: max_staleness exceeded", slog.LevelWarn
		}
		a.d.Log.Log(context.Background(), level, msg, events.Attr(events.PolicyState),
			"policy", st.Name, "from", from, "to", st.State)
	}
	a.policyStates = next
}

func (a *Agent) applyLocked(ctx context.Context, rs *ir.Ruleset) error {
	if err := a.applyKernel(ctx, rs); err != nil {
		return err
	}
	a.applied = rs
	return nil
}

// applyKernel is the only caller of Applier.Apply; it reports each
// successful apply (path taken, duration) to the metrics.
func (a *Agent) applyKernel(ctx context.Context, rs *ir.Ruleset) error {
	start := time.Now()
	if err := a.d.Applier.Apply(ctx, rs); err != nil {
		return err
	}
	mode := ""
	if m, ok := a.d.Applier.(interface{ LastApplyMode() string }); ok {
		mode = m.LastApplyMode()
	}
	a.d.Reporter.ObserveApply(mode, time.Since(start))
	return nil
}

// renderInput builds render.Input, applying max_staleness / on_failure
// (spec section 6). Fail-open is only possible when the manifest passed
// validation with AllowFailOpen, i.e. the local config permits it.
//
// List entries whose expiry (`# expires=...`, spec 4.3) has passed are
// dropped here, on every pass: Reconcile re-enforces each pass, and the
// rendered ruleset then differs from the applied one, so an expiry is
// enforced (and the generation marker updated) by the next pass even when
// the manifest did not change. The kernel removes them on time by itself
// via per-element timeouts.
func (a *Agent) renderInput(des *desired) (render.Input, []report.PolicyStatus, string) {
	now := a.d.Now()
	in := render.Input{
		Table:          a.d.Config.TableName,
		DefaultInbound: a.d.Config.DefaultInbound,
		SafeList:       a.d.Config.SafeList,
		Lists:          unexpiredLists(des.listsByName, now),
		DropLog:        dropLog(a.d.Config),
	}
	enforcement := report.EnforcementClosed
	var statuses []report.PolicyStatus
	if des.manifest.Filter == nil {
		return in, statuses, enforcement
	}
	// Staleness counts from the last source contact. With none since the
	// agent started (last-known-good restored, source unreachable or
	// serving only an expired manifest), it counts from the expiry of the
	// enforced manifest once that has passed: no contact can have confirmed
	// it since.
	ref := a.sourceOK
	if exp := des.manifest.Expires; ref.IsZero() && !exp.IsZero() && !exp.After(now) {
		ref = exp
	}
	for _, p := range des.manifest.Filter.Policies {
		st := render.Enforcing
		label := "enforcing"
		if p.MaxStaleness != nil && p.MaxStaleness.Duration > 0 && !ref.IsZero() &&
			now.Sub(ref) > p.MaxStaleness.Duration {
			if p.OnFailure == config.FailOpen && a.d.Config.AllowFailOpen {
				st, label = render.FailedOpen, "failed_open"
				enforcement = report.EnforcementOpen
			} else if p.OnFailure == config.FailClosedNew {
				st, label = render.FailedClosedNew, "failed_closed_new"
			} else {
				st, label = render.FailedClosed, "failed_closed"
			}
		}
		in.Policies = append(in.Policies, render.PolicyInput{Policy: p, State: st})
		statuses = append(statuses, report.PolicyStatus{Name: p.Name, State: label})
	}
	return in, statuses, enforcement
}

// dropLog returns the renderer's drop-log settings, or nil when drop
// logging is off.
func dropLog(c *config.AgentConfig) *render.DropLog {
	d := c.Log.Drops
	if !d.Enabled {
		return nil
	}
	or := func(p *int, def int) int {
		if p != nil {
			return *p
		}
		return def
	}
	return &render.DropLog{
		Group:          uint16(or(d.NFLOGGroup, config.DefaultNFLOGGroup)),
		Rate:           uint32(or(d.RatePerSecond, config.DefaultDropLogRate)),
		Burst:          uint32(or(d.Burst, config.DefaultDropLogBurst)),
		DefaultInbound: d.DefaultInbound,
	}
}

// unexpiredLists returns byName without the entries expired at now. The
// map is copied only if some entry expired.
func unexpiredLists(byName map[string]lists.List, now time.Time) map[string]lists.List {
	var out map[string]lists.List
	for name, l := range byName {
		u := l.Unexpired(now)
		if u.Len() == l.Len() {
			continue
		}
		if out == nil {
			out = make(map[string]lists.List, len(byName))
			for n, l := range byName {
				out[n] = l
			}
		}
		out[name] = u
	}
	if out == nil {
		return byName
	}
	return out
}

// driftExpiryTolerance: set elements expiring this close to the drift
// check's clock may or may not be gone from the kernel yet (its timeouts
// run on its own clock, and older kernels remove expired elements about
// once a second); both states count as in sync.
const driftExpiryTolerance = 2 * time.Second

// CheckDrift verifies the kernel still has our table (decision D9) and
// re-applies the last ruleset if it was removed or changed. It reports
// whether drift was found.
//
// The comparison covers set elements exactly (not just counts), so it also
// catches edits inside the table that leave the generation marker alone.
// The applier plans element updates against the ruleset it applied last
// when the marker matches (nftables.Applier), so on drift it is told to
// forget that state (ForgetState) before re-applying, which makes it read
// the table back.
func (a *Agent) CheckDrift(ctx context.Context) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == nil {
		return false, nil
	}
	cur, err := a.d.Applier.Current(ctx)
	if err != nil {
		return false, fmt.Errorf("read current ruleset: %w", err)
	}
	if cur != nil {
		got, now := fingerprint(cur), a.d.Now()
		for _, at := range []time.Time{now, now.Add(-driftExpiryTolerance), now.Add(driftExpiryTolerance)} {
			if got == fingerprint(ir.Unexpired(a.applied, at)) {
				return false, nil
			}
		}
	}
	a.d.Log.Warn("ruleset drift detected; re-applying", events.Attr(events.DriftRepaired), "table_present", cur != nil)
	a.d.Reporter.Update(func(s *report.Status) { s.DriftEvents++ })
	if f, ok := a.d.Applier.(interface{ ForgetState() }); ok {
		f.ForgetState()
	}
	if err := a.applyKernel(ctx, a.applied); err != nil {
		return true, fmt.Errorf("re-apply after drift: %w", err)
	}
	return true, nil
}

// fingerprint summarizes what drift detection compares: set names and
// elements (sorted), chain names and rule counts. Robust to formatting
// differences in read-back rules; element expiries are not compared (the
// kernel reports only the time left).
func fingerprint(rs *ir.Ruleset) string {
	var b bytes.Buffer
	sets := append([]ir.Set(nil), rs.Sets...)
	sort.Slice(sets, func(i, j int) bool { return sets[i].Name < sets[j].Name })
	for _, s := range sets {
		fmt.Fprintf(&b, "s:%s:%d:", s.Name, len(s.Elements))
		elems := slices.Clone(s.Elements)
		slices.SortFunc(elems, func(x, y netip.Prefix) int {
			if c := x.Addr().Compare(y.Addr()); c != 0 {
				return c
			}
			return x.Bits() - y.Bits()
		})
		for _, p := range elems {
			b.WriteString(p.String())
			b.WriteByte(',')
		}
		b.WriteByte(';')
	}
	chains := append([]ir.Chain(nil), rs.Chains...)
	sort.Slice(chains, func(i, j int) bool { return chains[i].Name < chains[j].Name })
	for _, c := range chains {
		fmt.Fprintf(&b, "c:%s:%d;", c.Name, len(c.Rules))
	}
	return b.String()
}

// sameRuleset reports whether a and b are the same ruleset, including
// element expiries (compared as absolute times, so the result does not
// depend on the clock).
func sameRuleset(a, b *ir.Ruleset) bool {
	if a == nil || b == nil || len(a.Sets) != len(b.Sets) {
		return false
	}
	for i := range a.Sets {
		if !maps.EqualFunc(a.Sets[i].Expires, b.Sets[i].Expires, time.Time.Equal) {
			return false
		}
	}
	return render.TextAt(withoutExpiries(a), time.Time{}) == render.TextAt(withoutExpiries(b), time.Time{})
}

// withoutExpiries returns rs with Set.Expires cleared (sets copied).
func withoutExpiries(rs *ir.Ruleset) *ir.Ruleset {
	c := *rs
	c.Sets = slices.Clone(rs.Sets)
	for i := range c.Sets {
		c.Sets[i].Expires = nil
	}
	return &c
}

// sectionHashes hashes each top-level stanza separately (spec 4.2).
func sectionHashes(manifest []byte) map[string]string {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(manifest, &top); err != nil {
		return nil
	}
	out := map[string]string{}
	for _, k := range []string{"filter", "proxy"} {
		v, ok := top[k]
		if !ok {
			continue
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, v); err != nil {
			return nil
		}
		out[k] = lists.SHA256Hex(buf.Bytes())
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// listStats computes per-list counts and, for lists whose content changed
// since the previous apply, the prefix-level diff (spec 4.4, M2).
func (a *Agent) listStats(des *desired) []report.ListStatus {
	prev := a.listStatus
	cur := make(map[string]report.ListStatus, len(des.listsByName))
	var out []report.ListStatus
	for _, name := range sortedKeys(des.listsByName) {
		l := des.listsByName[name]
		st := report.ListStatus{Name: name, SHA256: des.shaByName[name], V4: len(l.V4), V6: len(l.V6)}
		switch p, ok := prev[name]; {
		case ok && p.SHA256 == st.SHA256:
			st.Added, st.Removed = p.Added, p.Removed
		case ok && a.current != nil:
			if old, ok := a.current.listsByName[name]; ok {
				added, removed := lists.Diff(old, l)
				st.Added, st.Removed = added.Len(), removed.Len()
			}
		default:
			st.Added = l.Len()
		}
		cur[name] = st
		out = append(out, st)
	}
	a.listStatus = cur
	return out
}

// safeListConflicts warns when a deny list overlaps a safe-list source. The
// safe list is evaluated first and wins, so the deny entry has no effect for
// that range; authors usually want to know (spec 5, M2 validators).
func safeListConflicts(m *config.Manifest, byName map[string]lists.List, safe []config.SafeEntry) []string {
	if m.Filter == nil || len(safe) == 0 {
		return nil
	}
	type sp struct {
		entry string
		p     netip.Prefix
	}
	var safes []sp
	for _, e := range safe {
		for _, src := range e.Sources {
			p, err := netip.ParsePrefix(src)
			if err != nil {
				a, aerr := netip.ParseAddr(src)
				if aerr != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			safes = append(safes, sp{e.Name, p.Masked()})
		}
	}
	denyLists := map[string]bool{}
	for _, p := range m.Filter.Policies {
		for _, d := range p.Deny {
			denyLists[d] = true
		}
	}
	var warns []string
	for _, name := range sortedKeys(denyLists) {
		l := byName[name]
		for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
			for _, p := range fam {
				for _, s := range safes {
					if p.Overlaps(s.p) {
						warns = append(warns, fmt.Sprintf(
							"deny list %q entry %s overlaps safe-list entry %q (%s); the safe list wins for the overlap",
							name, p, s.entry, s.p))
						if len(warns) >= 50 {
							return append(warns, "more safe-list overlaps not shown")
						}
					}
				}
			}
		}
	}
	return warns
}

// checkOverride limits where a signed manifest may point list downloads.
// Lists are hash-pinned, so an override cannot change what is enforced, but
// the agent should not read arbitrary local files on a remote document's
// say-so: local paths are only allowed when the main source is itself local.
func (a *Agent) checkOverride(override string) error {
	lower := strings.ToLower(override)
	local := strings.HasPrefix(lower, "file://") || !strings.Contains(lower, "://")
	if local && a.d.Config.Source.Type != config.SourceFile {
		return fmt.Errorf("list source %q: local paths are only allowed when the agent's source is a file source", override)
	}
	return nil
}
