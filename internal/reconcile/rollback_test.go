package reconcile

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/report"
)

// enableRollback turns the rollback timer on with tiny durations. cmd is
// "true", "false" or "" (no command).
func (f *fixture) enableRollback(cmd string, window time.Duration) {
	f.t.Helper()
	f.cfg.Rollback.Window = &config.Duration{Duration: window}
	f.cfg.Rollback.CheckInterval = &config.Duration{Duration: 15 * time.Millisecond}
	f.cfg.Rollback.Command = nil
	if cmd != "" {
		p, err := exec.LookPath(cmd)
		if err != nil {
			f.t.Skipf("%s not found: %v", cmd, err)
		}
		f.cfg.Rollback.Command = []string{p}
	}
}

// structural publishes a manifest whose web policy has an extra port: a
// structural change relative to the default manifest.
func (f *fixture) publishStructural(port int) {
	f.publish(defaultLists, func(m map[string]any) {
		pol := m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)
		pol["ports"] = map[string]any{"tcp": []any{443, port}}
	})
}

func (f *fixture) persistedVersion() uint64 {
	f.t.Helper()
	v, ok, err := f.store.LastVersion()
	if err != nil {
		f.t.Fatal(err)
	}
	if !ok {
		return 0
	}
	return v
}

func TestRollbackStructuralChangePasses(t *testing.T) {
	f := newFixture(t)
	if err := f.agent.ApplyBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.enableRollback("true", 50*time.Millisecond)
	var health int
	f.agent.d.HealthCheck = func(context.Context) error { health++; return nil }
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if f.persistedVersion() != 1 || health < 2 {
		t.Fatalf("persisted %d, health checks %d", f.persistedVersion(), health)
	}
	f.publishStructural(444)
	f.mustReconcile()
	s := f.rep.Snapshot()
	if f.persistedVersion() != 2 || s.ConfigVersion != 2 || s.Rollbacks != 0 || s.LastRollback != nil {
		t.Fatalf("persisted %d, status %+v", f.persistedVersion(), s)
	}
}

func TestRollbackFailingCommand(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil) // v1, timer off
	f.mustReconcile()
	before, applies := f.app.kernel, f.app.applies

	f.enableRollback("false", 40*time.Millisecond)
	f.publishStructural(444) // v2
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback") || !strings.Contains(err.Error(), "false") {
		t.Fatalf("err = %v, want rollback by the command", err)
	}
	if f.app.kernel != before || f.app.applies != applies+2 {
		t.Fatalf("previous ruleset not restored (applies %d -> %d)", applies, f.app.applies)
	}
	if v := f.persistedVersion(); v != 1 {
		t.Fatalf("persisted version %d, want 1", v)
	}
	s := f.rep.Snapshot()
	if !s.Configured || s.ConfigVersion != 1 || s.Rollbacks != 1 || s.LastRollback == nil ||
		s.LastRollback.Version != 2 || s.LastRollback.Retry || !strings.Contains(s.LastError, "rollback") {
		t.Fatalf("status %+v / %+v", s, s.LastRollback)
	}
	if f.agent.current == nil || f.agent.current.manifest.Version != 1 {
		t.Fatal("current config is not the previous one")
	}

	// The same manifest is not applied again.
	applies = f.app.applies
	_ = f.agent.Reconcile(context.Background())
	if f.app.applies != applies || f.rep.Snapshot().Rollbacks != 1 {
		t.Fatalf("rejected manifest re-applied (applies %d -> %d)", applies, f.app.applies)
	}

	// A new manifest (different bytes) is tried; this one passes.
	f.enableRollback("true", 40*time.Millisecond)
	f.publishStructural(445) // v3
	f.mustReconcile()
	if v := f.persistedVersion(); v != 3 || f.rep.Snapshot().ConfigVersion != 3 {
		t.Fatalf("new manifest not applied: persisted %d", v)
	}
}

func TestRollbackSkippedForElementChanges(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.enableRollback("false", time.Hour) // would fail and block if it ran
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.0/24\n", "office": defaultLists["office"]}, nil)
	f.mustReconcile()
	if f.persistedVersion() != 2 || setElems(f.app.kernel, "list_block_v4") != 2 {
		t.Fatal("element-only change not applied")
	}
}

func TestRollbackWindowZeroDisables(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.enableRollback("false", 0)
	f.publishStructural(444)
	f.mustReconcile()
	if f.persistedVersion() != 2 {
		t.Fatal("structural change not applied with the timer disabled")
	}
}

func TestRollbackOnDriftDuringWindow(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	before := f.app.kernel
	f.enableRollback("", time.Second)
	f.agent.d.HealthCheck = func(context.Context) error {
		f.app.kernel = nil // someone ran `nft flush ruleset` during the window
		return nil
	}
	f.publishStructural(444)
	start := time.Now()
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("err = %v, want missing-table rollback", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("rollback waited for the whole window")
	}
	if f.app.kernel != before || f.persistedVersion() != 1 {
		t.Fatal("previous ruleset not restored after drift")
	}
}

func TestRollbackContextCancelled(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	before := f.app.kernel
	f.enableRollback("", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.agent.d.HealthCheck = func(context.Context) error { cancel(); return nil }
	f.publishStructural(444)
	err := f.agent.Reconcile(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if f.app.kernel != before || f.persistedVersion() != 1 {
		t.Fatal("interrupted change not reverted, or persisted")
	}
	if ev := f.rep.Snapshot().LastRollback; ev == nil || !ev.Retry {
		t.Fatalf("last_rollback = %+v, want retry", ev)
	}
	// Not remembered as rejected: the next pass tries it again.
	f.agent.d.HealthCheck = nil
	f.enableRollback("", 20*time.Millisecond)
	f.mustReconcile()
	if f.persistedVersion() != 2 {
		t.Fatal("interrupted manifest not retried")
	}
}

func TestRollbackFirstConfigReturnsToBaseline(t *testing.T) {
	f := newFixture(t)
	if err := f.agent.ApplyBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseline := f.app.kernel
	f.enableRollback("false", 30*time.Millisecond)
	f.publish(defaultLists, nil)
	if err := f.agent.Reconcile(context.Background()); err == nil {
		t.Fatal("expected rollback")
	}
	if f.app.kernel != baseline || f.agent.current != nil {
		t.Fatal("baseline not restored")
	}
	if _, ok, _ := f.store.LastVersion(); ok {
		t.Fatal("rejected first config persisted")
	}
	s := f.rep.Snapshot()
	if s.Configured || s.Enforcement != report.EnforcementBaseline || s.Rollbacks != 1 {
		t.Fatalf("status %+v", s)
	}
	applies := f.app.applies
	if err := f.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v, want rejected-manifest error", err)
	}
	if f.app.applies != applies {
		t.Fatal("rejected manifest re-applied over the baseline")
	}
}

func TestRollbackFailedRevertRetried(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	before := f.app.kernel
	f.enableRollback("", time.Second)
	f.agent.d.HealthCheck = func(context.Context) error {
		f.app.fail = errors.New("netlink busy") // the revert apply fails
		return errors.New("unhealthy")
	}
	f.publishStructural(444)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "will retry") {
		t.Fatalf("err = %v", err)
	}
	f.app.fail = nil
	f.agent.d.HealthCheck = nil
	_ = f.agent.Reconcile(context.Background())
	if f.app.kernel != before || f.persistedVersion() != 1 {
		t.Fatal("revert not retried")
	}
}

func TestCheckSafeList(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	want := f.app.kernel
	if err := checkSafeList(want, want); err != nil {
		t.Fatal(err)
	}
	// Same counts (passes the fingerprint), but the safe rule was replaced.
	cur := cloneRuleset(want)
	var hit bool
	for ci := range cur.Chains {
		for ri, r := range cur.Chains[ci].Rules {
			if strings.HasPrefix(r.Comment, "safe:") {
				cur.Chains[ci].Rules[ri].Comment = "other"
				hit = true
			}
		}
	}
	if !hit {
		t.Fatal("no safe-list rule rendered")
	}
	if fingerprint(cur) != fingerprint(want) {
		t.Fatal("test setup: fingerprints differ")
	}
	if err := checkSafeList(want, cur); err == nil || !strings.Contains(err.Error(), "safe:ssh") {
		t.Fatalf("err = %v", err)
	}
	// Emptied safe set.
	cur = cloneRuleset(want)
	for i := range cur.Sets {
		if strings.Contains(cur.Sets[i].Name, "ssh") {
			cur.Sets[i].Elements = nil
		}
	}
	if err := checkSafeList(want, cur); err == nil || !strings.Contains(err.Error(), "elements") {
		t.Fatalf("err = %v", err)
	}
}

func TestStructureKeyIgnoresElements(t *testing.T) {
	a := &ir.Ruleset{Table: "t", Sets: []ir.Set{{Name: "s", Family: ir.IPv4, Size: 8}}}
	b := cloneRuleset(a)
	b.Sets[0].Size = 64
	b.Sets[0].Elements = nil
	if structureKey(a) != structureKey(b) {
		t.Fatal("elements/size should not matter")
	}
	b.Sets[0].Name = "s2"
	if structureKey(a) == structureKey(b) {
		t.Fatal("set name change is structural")
	}
}

func cloneRuleset(rs *ir.Ruleset) *ir.Ruleset {
	c := &ir.Ruleset{Table: rs.Table}
	for _, s := range rs.Sets {
		s.Elements = append(s.Elements[:0:0], s.Elements...)
		c.Sets = append(c.Sets, s)
	}
	for _, ch := range rs.Chains {
		ch.Rules = append(ch.Rules[:0:0], ch.Rules...)
		c.Chains = append(c.Chains, ch)
	}
	return c
}
