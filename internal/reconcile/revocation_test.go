package reconcile

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/revoke"
)

type revokeCall struct {
	trigger     string
	old, new    *revoke.View
	healthSoFar int // self-check rounds completed when revocation ran
}

type fakeRevoker struct {
	calls  []revokeCall
	health *int
}

func (r *fakeRevoker) Run(_ context.Context, old, new *revoke.View, trigger string) *report.RevocationRun {
	r.calls = append(r.calls, revokeCall{trigger, old, new, *r.health})
	return &report.RevocationRun{Trigger: trigger, FlowsKilled: 3, SocketsKilled: 2,
		Policies: []report.PolicyRevocation{{Name: "web", Flows: 3, FlowsKilled: 3}}}
}

func (r *fakeRevoker) Status() report.RevocationStatus {
	return report.RevocationStatus{Enabled: true, Conntrack: report.Capability{Supported: true}}
}

func (f *fixture) withRevoker() (*fakeRevoker, *int) {
	health := new(int)
	r := &fakeRevoker{health: health}
	f.agent.d.Revoker = r
	f.agent.d.HealthCheck = func(context.Context) error { *health++; return nil }
	return r, health
}

func blockLists(block string) map[string]string {
	return map[string]string{"block": block, "office": defaultLists["office"]}
}

// Element-only changes are revoked right after the apply; structural ones
// only after the rollback window passed; rolled-back ones never.
func TestRevocationTiming(t *testing.T) {
	f := newFixture(t)
	rev, health := f.withRevoker()
	f.enableRollback("", 60*time.Millisecond)

	f.publish(defaultLists, nil) // first config after baseline: nothing to compare
	f.mustReconcile()
	if len(rev.calls) != 0 {
		t.Fatalf("revoked on first apply: %+v", rev.calls)
	}

	*health = 0
	f.publish(blockLists("192.0.2.0/24\n203.0.113.9\n"), nil) // element-only
	f.mustReconcile()
	if len(rev.calls) != 1 || rev.calls[0].trigger != revoke.TriggerApply || rev.calls[0].healthSoFar != 0 {
		t.Fatalf("element-only: calls %+v", rev.calls)
	}
	c := rev.calls[0]
	if got := c.new.Lists["block"].Len(); got != 2 || c.old.Lists["block"].Len() != 1 {
		t.Errorf("views: old %v new %v", c.old.Lists["block"], c.new.Lists["block"])
	}
	s := f.rep.Snapshot()
	if s.FlowsKilled != 3 || s.SocketsKilled != 2 || s.Revocation == nil || s.Revocation.LastRun == nil ||
		s.Revocation.LastRun.ConfigVersion != 2 || !s.Revocation.Conntrack.Supported {
		t.Errorf("status %+v %+v", s, s.Revocation)
	}

	// Structural change: revoked only after all self-check rounds.
	*health = 0
	f.publishStructural(444)
	f.mustReconcile()
	if len(rev.calls) != 2 || rev.calls[1].healthSoFar < 2 || rev.calls[1].healthSoFar != *health {
		t.Fatalf("structural: calls %+v (health %d)", rev.calls, *health)
	}

	// Structural change that is rolled back: no revocation.
	f.enableRollback("false", 40*time.Millisecond)
	f.agent.d.HealthCheck = func(context.Context) error { *health++; return nil }
	f.publishStructural(445)
	if err := f.agent.Reconcile(context.Background()); err == nil {
		t.Fatal("rollback expected")
	}
	if len(rev.calls) != 2 {
		t.Fatalf("revoked a rolled-back change: %+v", rev.calls[2:])
	}

	// Unchanged state: no run.
	f.mustReconcile()
	if len(rev.calls) != 2 {
		t.Fatalf("revoked without a change: %d calls", len(rev.calls))
	}
}

// A policy failing closed on staleness revokes; the state compared is the
// enforcing one before.
func TestRevocationFailedClosed(t *testing.T) {
	f := newFixture(t)
	rev, _ := f.withRevoker()
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if len(rev.calls) != 0 {
		t.Fatal("unexpected revocation")
	}
	// Source goes away; web has max_staleness 1h.
	if err := os.Remove(filepath.Join(f.srcDir, "config.json")); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(30 * time.Minute)
	_ = f.agent.Reconcile(context.Background())
	if len(rev.calls) != 0 {
		t.Fatal("revoked before max_staleness")
	}
	f.now = f.now.Add(time.Hour)
	_ = f.agent.Reconcile(context.Background())
	if len(rev.calls) != 1 || rev.calls[0].trigger != revoke.TriggerStaleness {
		t.Fatalf("calls %+v", rev.calls)
	}
	c := rev.calls[0]
	if c.old.Policies[0].State != render.Enforcing || c.new.Policies[0].State != render.FailedClosed {
		t.Errorf("states old %v new %v", c.old.Policies[0].State, c.new.Policies[0].State)
	}
	// Staying failed closed does not revoke again.
	f.now = f.now.Add(time.Minute)
	_ = f.agent.Reconcile(context.Background())
	if len(rev.calls) != 1 {
		t.Fatalf("revoked again: %d", len(rev.calls))
	}
}
