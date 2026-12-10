package reconcile

// Rollback timer (spec section 9, decision D7).
//
// After a structural change the agent runs a self-check every
// rollback.check_interval until rollback.window has elapsed, holding the
// agent mutex (drift checks and other passes wait; nothing fights the
// check). Checks, in order:
//
//  1. the kernel table still matches what was applied (Applier.Current,
//     compared like CheckDrift: set and chain names, element and rule counts);
//  2. every safe-list rule (comment "safe:<name>") is present in its chain,
//     and the set it references holds the expected number of elements;
//  3. Deps.HealthCheck (the daemon's own /healthz), if set;
//  4. rollback.command, if configured (exit status 0 = healthy).
//
// The config source is deliberately not checked: an unreachable source must
// not revert a good config (D7).
//
// If a check fails, the previous ruleset (exactly what was in the kernel
// before the change: last-known-good, or the baseline) is re-applied, the
// previous config stays current, the new one is not persisted, and its
// sha256 is remembered (in memory only) so the same manifest is not applied
// again; a manifest with different bytes is tried normally.
//
// If ctx is cancelled during the window (shutdown, Ctrl-C on run --once), the
// change has not been confirmed, so it is reverted as well, using a fresh
// short-lived context. It is not remembered as rejected: the next start
// loads last-known-good (the old config, since the new one was never
// persisted) and tries the new manifest again. Reverting keeps the kernel
// consistent with what is persisted and means an unconfirmed structural
// change never stays in force without an agent supervising it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/shadowdao/nfsync/internal/events"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/cmdenv"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
)

// revertTimeout bounds the revert apply after the window was interrupted.
const revertTimeout = 30 * time.Second

type rejection struct {
	version uint64
	expires time.Time // the rejected manifest's expires
	at      time.Time
	reason  string
}

// saved is the agent state before a change, restored on rollback.
type saved struct {
	applied    *ir.Ruleset
	current    *desired
	lastSizes  map[string]int
	listStatus map[string]report.ListStatus
	status     report.Status
	view       *appliedView
}

func (a *Agent) saveLocked() saved {
	return saved{applied: a.applied, current: a.current, lastSizes: a.lastSizes,
		listStatus: a.listStatus, status: a.d.Reporter.Snapshot(), view: a.view}
}

func (a *Agent) rollbackWindow() time.Duration {
	if w := a.d.Config.Rollback.Window; w != nil {
		return w.Duration
	}
	return config.DefaultRollbackWindow
}

func (a *Agent) checkInterval() time.Duration {
	if d := a.d.Config.Rollback.CheckInterval; d != nil && d.Duration > 0 {
		return d.Duration
	}
	return config.DefaultRollbackCheckInterval
}

func (a *Agent) commandTimeout() time.Duration {
	if d := a.d.Config.Rollback.CommandTimeout; d != nil && d.Duration > 0 {
		return d.Duration
	}
	return config.DefaultRollbackCommandTimeout
}

// needsSelfCheck reports whether the change from prev to a.applied gets the
// rollback self-check: structural changes always, list-only changes with
// rollback.on_list_changes (issue #1).
func (a *Agent) needsSelfCheck(prev *ir.Ruleset) bool {
	if a.d.Config.Rollback.OnListChanges && a.applied != prev {
		if m, ok := a.d.Applier.(interface{ LastApplyMode() string }); !ok || m.LastApplyMode() != "noop" {
			return true
		}
	}
	return a.structuralChange(prev)
}

// structuralChange reports whether the last enforceLocked made a structural
// change relative to prev (the ruleset in the kernel before it): anything
// other than set elements. Nothing applied, or the applier reporting an
// element-only or no-op apply, is not structural. A first apply with nothing
// known before is.
func (a *Agent) structuralChange(prev *ir.Ruleset) bool {
	if a.applied == prev {
		return false // enforceLocked found nothing to apply
	}
	if m, ok := a.d.Applier.(interface{ LastApplyMode() string }); ok {
		switch m.LastApplyMode() {
		case "elements", "noop":
			return false
		}
	}
	if prev == nil {
		return true
	}
	return structureKey(prev) != structureKey(a.applied)
}

// structureKey is the ruleset's text form without set elements and sizes.
func structureKey(rs *ir.Ruleset) string {
	c := *rs
	c.Sets = make([]ir.Set, len(rs.Sets))
	for i, s := range rs.Sets {
		s.Elements, s.Size = nil, 0
		c.Sets[i] = s
	}
	return render.Text(&c)
}

// selfCheck runs the checks every interval until window has elapsed. It
// returns the first failure, or ctx's error if ctx ends first.
func (a *Agent) selfCheck(ctx context.Context, version uint64, window time.Duration) error {
	interval := a.checkInterval()
	deadline := time.Now().Add(window)
	t := time.NewTimer(0)
	defer t.Stop()
	<-t.C
	for round := 1; ; round++ {
		wait := min(interval, time.Until(deadline))
		if wait > 0 {
			t.Reset(wait)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		if err := a.checkOnce(ctx, version); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		a.d.Log.Debug("self-check passed", "round", round)
		if time.Until(deadline) <= 0 {
			return nil
		}
	}
}

// checkOnce runs one round of self-checks against a.applied.
func (a *Agent) checkOnce(ctx context.Context, version uint64) error {
	want := a.applied
	cur, err := a.d.Applier.Current(ctx)
	if err != nil {
		return fmt.Errorf("read back ruleset: %w", err)
	}
	if cur == nil {
		return fmt.Errorf("table %q is missing from the kernel", want.Table)
	}
	if fingerprint(cur) != fingerprint(want) {
		return errors.New("kernel ruleset no longer matches the applied one (drift)")
	}
	if err := checkSafeList(want, cur); err != nil {
		return err
	}
	if h := a.d.HealthCheck; h != nil {
		hctx, cancel := context.WithTimeout(ctx, a.commandTimeout())
		err := h(hctx)
		cancel()
		if err != nil {
			return fmt.Errorf("health check: %w", err)
		}
	}
	if argv := a.d.Config.Rollback.Command; len(argv) > 0 {
		if err := a.runCommand(ctx, argv, version); err != nil {
			return err
		}
	}
	return nil
}

// checkSafeList verifies that every safe-list rule of want is in the same
// chain of cur, and that the sets they match on hold as many elements as
// rendered.
func checkSafeList(want, cur *ir.Ruleset) error {
	curChains := map[string]*ir.Chain{}
	for i := range cur.Chains {
		curChains[cur.Chains[i].Name] = &cur.Chains[i]
	}
	curSets := map[string]int{}
	for _, s := range cur.Sets {
		curSets[s.Name] = len(s.Elements)
	}
	wantSets := map[string]int{}
	for _, s := range want.Sets {
		wantSets[s.Name] = len(s.Elements)
	}
	for _, c := range want.Chains {
		for _, r := range c.Rules {
			if !strings.HasPrefix(r.Comment, "safe:") {
				continue
			}
			kc := curChains[c.Name]
			found := false
			if kc != nil {
				for _, kr := range kc.Rules {
					if kr.Comment == r.Comment && kr.Verdict == r.Verdict && kr.Match.SrcSet == r.Match.SrcSet &&
						kr.Match.L4Proto == r.Match.L4Proto && len(kr.Match.DPorts) == len(r.Match.DPorts) {
						found = true
						break
					}
				}
			}
			if !found {
				return fmt.Errorf("safe-list rule %q (set %s) is missing from chain %s", r.Comment, r.Match.SrcSet, c.Name)
			}
			if s := r.Match.SrcSet; s != "" {
				n, ok := curSets[s]
				if !ok || n != wantSets[s] {
					return fmt.Errorf("safe-list set %s has %d elements in the kernel, want %d", s, n, wantSets[s])
				}
			}
		}
	}
	return nil
}

// safeListKey describes the safe-list rules of rs and the elements of the
// sets they match on, for an exact comparison (sameSafeList).
func safeListKey(rs *ir.Ruleset) string {
	sets := map[string][]netip.Prefix{}
	for _, s := range rs.Sets {
		sets[s.Name] = s.Elements
	}
	var lines []string
	for _, c := range rs.Chains {
		for _, r := range c.Rules {
			if !strings.HasPrefix(r.Comment, "safe:") {
				continue
			}
			elems := slices.Clone(sets[r.Match.SrcSet])
			slices.SortFunc(elems, func(x, y netip.Prefix) int { return strings.Compare(x.String(), y.String()) })
			lines = append(lines, fmt.Sprintf("%s|%s|%v|%s|%v|%s|%v", c.Name, r.Comment, r.Verdict,
				r.Match.L4Proto, r.Match.DPorts, r.Match.SrcSet, elems))
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// sameSafeList reports whether cur has exactly the safe-list rules and
// sources of want: none missing, changed or extra.
func sameSafeList(want, cur *ir.Ruleset) bool {
	return safeListKey(want) == safeListKey(cur)
}

// runCommand runs the operator's check without a shell.
func (a *Agent) runCommand(ctx context.Context, argv []string, version uint64) error {
	cctx, cancel := context.WithTimeout(ctx, a.commandTimeout())
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = cmdenv.Env(fmt.Sprintf("NFSYNC_CONFIG_VERSION=%d", version))
	cmd.WaitDelay = time.Second // don't hang on pipes held open by grandchildren
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		err = fmt.Errorf("timed out after %s", a.commandTimeout())
	}
	msg := strings.TrimSpace(out.String())
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	if msg != "" {
		return fmt.Errorf("rollback command %q: %w: %s", argv[0], err, msg)
	}
	return fmt.Errorf("rollback command %q: %w", argv[0], err)
}

// rollbackLocked reverts a structural change whose self-check failed (or was
// interrupted by ctx), or a change whose proxy apply failed (proxy.go), to
// prev, and reports it. It returns the error for the
// reconcile pass.
func (a *Agent) rollbackLocked(ctx context.Context, prev saved, des *desired, sha, etag string, cause error) error {
	interrupted := ctx.Err() != nil
	rctx := ctx
	if interrupted {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), revertTimeout)
		defer cancel()
	}
	version := des.manifest.Version
	reason := cause.Error()
	if interrupted {
		reason = "self-check interrupted (" + reason + ")"
	}
	a.d.Log.Error("ROLLBACK: restoring previous ruleset", events.Attr(events.Rollback), "result", "rolled_back",
		"version", version, "reason", reason, "previous_version", prev.status.ConfigVersion)

	target := prev.applied
	var revertErr error
	if target == nil {
		target, revertErr = render.Baseline(a.d.Config.TableName, a.d.Config.SafeList)
	}
	if revertErr == nil && target != a.applied {
		revertErr = a.applyLocked(rctx, target)
	}
	if revertErr != nil {
		a.revertTo = target // retried at the start of the next pass
	}
	// Proxy mode: hand the previous proxy config back as well (with
	// no_revoke: a rollback never closes connections, D14), or remove
	// config.json when there is none.
	if err := a.restoreProxy(rctx, prev.current); err != nil {
		a.d.Log.Error("rollback: restoring the previous proxy config failed; retried on the next pass", events.Attr(events.ProxyFailed), "err", err)
	}

	a.current, a.lastSizes, a.listStatus = prev.current, prev.lastSizes, prev.listStatus
	a.view = prev.view
	now := a.d.Now()
	ev := &report.RollbackEvent{At: now, Version: version, ManifestSHA256: sha, Reason: reason, Retry: interrupted}
	a.d.Reporter.Update(func(s *report.Status) {
		p := prev.status
		s.Configured, s.ConfigVersion, s.ManifestSHA256 = p.Configured, p.ConfigVersion, p.ManifestSHA256
		s.SectionHashes, s.AppliedAt, s.Enforcement = p.SectionHashes, p.AppliedAt, p.Enforcement
		s.Policies, s.Warnings, s.Lists = p.Policies, p.Warnings, p.Lists
		if m, ok := a.d.Applier.(interface{ LastApplyMode() string }); ok && revertErr == nil {
			s.LastApplyMode = m.LastApplyMode()
		} else {
			s.LastApplyMode = p.LastApplyMode
		}
		s.Rollbacks++
		s.LastRollback = ev
	})
	if !interrupted {
		if a.rejected == nil {
			a.rejected = map[string]rejection{}
		}
		a.rejected[sha] = rejection{version: version, expires: des.manifest.Expires, at: now, reason: reason}
		a.setETag(etag, version, des.manifest.Expires)
	}

	err := fmt.Errorf("rollback: config version %d reverted: %s", version, reason)
	if interrupted {
		err = fmt.Errorf("rollback: config version %d reverted: self-check interrupted: %w", version, cause)
	}
	if revertErr != nil {
		return fmt.Errorf("%w; re-applying the previous ruleset failed (will retry): %v", err, revertErr)
	}
	return err
}
