package reconcile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/sign"
)

// Tests for the fixes from GitHub issue #1.

func policyChain(rs *ir.Ruleset, name string) *ir.Chain {
	for i := range rs.Chains {
		if rs.Chains[i].Name == render.PolicyChainName(name) {
			return &rs.Chains[i]
		}
	}
	return nil
}

func TestMaxStalenessClosedNewKeepsEstablished(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, func(m map[string]any) {
		pol := m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)
		pol["on_failure"] = "closed_new"
	})
	f.mustReconcile()
	os.Remove(filepath.Join(f.srcDir, "config.json"))
	f.now = f.now.Add(2 * time.Hour)
	_ = f.agent.Reconcile(context.Background())
	s := f.rep.Snapshot()
	if s.Policies[0].Name != "web" || s.Policies[0].State != "failed_closed_new" {
		t.Fatalf("policies %+v", s.Policies)
	}
	if s.Enforcement != report.EnforcementClosed {
		t.Fatalf("enforcement %q", s.Enforcement)
	}
	c := policyChain(f.app.kernel, "web")
	if c == nil || len(c.Rules) != 2 {
		t.Fatalf("web chain %+v", c)
	}
	if r := c.Rules[0]; r.Verdict != ir.Accept || strings.Join(r.Match.CtStates, ",") != "established,related" {
		t.Fatalf("first rule %+v, want ct state established,related accept", r)
	}
	if r := c.Rules[1]; r.Verdict != ir.Drop || len(r.Match.CtStates) != 0 {
		t.Fatalf("second rule %+v, want unconditional drop", r)
	}
}

func TestRollbackOnListChanges(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	before := f.app.kernel
	f.cfg.Rollback.OnListChanges = true
	f.enableRollback("false", 40*time.Millisecond)
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.0/24\n", "office": defaultLists["office"]}, nil)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("err = %v, want rollback of the list-only change", err)
	}
	if f.app.kernel != before || f.persistedVersion() != 1 {
		t.Fatalf("list-only change not rolled back (persisted %d)", f.persistedVersion())
	}
	// A passing check keeps it.
	f.enableRollback("true", 40*time.Millisecond)
	f.publish(map[string]string{"block": "192.0.2.0/24\n198.18.0.0/15\n", "office": defaultLists["office"]}, nil)
	f.mustReconcile()
	if f.persistedVersion() != 3 || setElems(f.app.kernel, "list_block_v4") != 2 {
		t.Fatal("list-only change not applied after a passing self-check")
	}
}

// corruptLKG replaces the stored signature so last-known-good fails to verify.
func (f *fixture) corruptLKG() {
	f.t.Helper()
	rec, err := f.store.Record()
	if err != nil {
		f.t.Fatal(err)
	}
	_, other, _ := sign.GenerateKey()
	b, _ := f.store.Load()
	b.Signature, _ = sign.Sign(b.Manifest, "k1", other)
	b.Generation = rec.Generation + 1
	if err := f.store.Save(*b); err != nil {
		f.t.Fatal(err)
	}
}

func TestKeepKernelRulesetOnCorruptLKG(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	enforced, applies := f.app.kernel, f.app.applies
	f.corruptLKG()
	f.newAgent() // restart
	lerr := f.agent.LoadLastKnownGood(context.Background())
	if lerr == nil {
		t.Fatal("corrupt LKG accepted")
	}
	kept, err := f.agent.KeepKernelRuleset(context.Background(), lerr)
	if err != nil || !kept {
		t.Fatalf("kept=%v err=%v, want the enforced ruleset kept", kept, err)
	}
	if f.app.kernel != enforced || f.app.applies != applies {
		t.Fatal("kernel ruleset replaced")
	}
	s := f.rep.Snapshot()
	if s.Configured || !strings.Contains(s.LastError, "keeping the ruleset") {
		t.Fatalf("status %+v", s)
	}
	// Drift is still repaired against the kept ruleset.
	f.app.kernel = nil
	if drift, err := f.agent.CheckDrift(context.Background()); err != nil || !drift || f.app.kernel != enforced {
		t.Fatalf("drift=%v err=%v; kept ruleset not restored", drift, err)
	}
	// A valid manifest replaces it as usual.
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if !f.rep.Snapshot().Configured {
		t.Fatal("not configured after a valid manifest")
	}
}

func TestKeepKernelRulesetRefusals(t *testing.T) {
	cause := errors.New("last-known-good: bad")
	// Empty kernel (boot): nothing to keep.
	f := newFixture(t)
	if kept, err := f.agent.KeepKernelRuleset(context.Background(), cause); kept || err != nil {
		t.Fatalf("empty kernel: kept=%v err=%v", kept, err)
	}
	// The baseline is not "kept": the caller re-applies it and reports baseline.
	if err := f.agent.ApplyBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kept, _ := f.agent.KeepKernelRuleset(context.Background(), cause); kept {
		t.Fatal("baseline kept")
	}
	// A table without the current safe list (agent.json changed) is not kept.
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.cfg.SafeList[0].Sources = []string{"172.16.0.0/12"}
	f.newAgent()
	if kept, _ := f.agent.KeepKernelRuleset(context.Background(), cause); kept {
		t.Fatal("ruleset with a different safe list kept")
	}
}

// tornSource serves a stale signature on the first read of the .sig only.
type tornSource struct {
	inner interface {
		Fetch(context.Context, string, string) ([]byte, string, bool, error)
	}
	staleSig []byte
	served   bool
}

func (s *tornSource) Fetch(ctx context.Context, p, etag string) ([]byte, string, bool, error) {
	if strings.HasSuffix(p, SignatureSuffix) && !s.served {
		s.served = true
		return s.staleSig, "", true, nil
	}
	return s.inner.Fetch(ctx, p, etag)
}

func TestTornReadRetried(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	oldSig, err := os.ReadFile(filepath.Join(f.srcDir, "config.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	f.publish(defaultLists, nil) // v2
	f.agent.d.Source = &tornSource{inner: f.agent.d.Source, staleSig: oldSig}
	f.mustReconcile()
	if f.rep.Snapshot().ConfigVersion != 2 {
		t.Fatalf("version %d, want 2 after the torn read is retried", f.rep.Snapshot().ConfigVersion)
	}
}

func TestSeedState(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil) // v1
	f.publish(defaultLists, nil) // v2
	v, err := f.agent.SeedState(context.Background())
	if err != nil || v != 2 {
		t.Fatalf("seed = %d, %v", v, err)
	}
	if f.app.applies != 0 || f.app.kernel != nil {
		t.Fatal("seed-state touched the kernel")
	}
	// A new instance booting from the seeded state dir enforces v2 even
	// with the source gone.
	os.Remove(filepath.Join(f.srcDir, "config.json"))
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	if setElems(f.app.kernel, "list_block_v4") != 1 || f.rep.Snapshot().ConfigVersion != 2 {
		t.Fatalf("seeded LKG not enforced: %+v", f.rep.Snapshot())
	}
	// Anti-rollback starts from the seeded version.
	f.version = 0
	f.publish(defaultLists, nil) // v1 again
	if _, err := f.agent.SeedState(context.Background()); err == nil {
		t.Fatal("lower version seeded over a higher one")
	}
}
