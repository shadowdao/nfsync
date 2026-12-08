package nftables

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shadowdao/nfsync/internal/ir"
)

// A full replace over an existing table never deletes the table or a base
// chain whose hook is unchanged (re-registering the hook let packets through
// on some kernels); it flushes every chain before deleting sets and regular
// chains, and the result equals a fresh apply.
func TestFullReplaceKeepsBaseChain(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial, DisableElementSync: true})
	rs := sampleRuleset()
	ctx := context.Background()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	k.calls = nil
	rs2 := sampleRuleset()
	rs2.Sets[2].Elements = pfx("198.51.100.0/24")
	rs2.Chains[1].Rules = rs2.Chains[1].Rules[:len(rs2.Chains[1].Rules)-1] // structural change
	if err := a.Apply(ctx, rs2); err != nil {
		t.Fatal(err)
	}
	c := k.calls
	if slices.Contains(c, "delete table 1 nfsync") || slices.Contains(c, "delete chain nfsync prerouting") {
		t.Fatalf("table or base chain deleted: %q", c)
	}
	lastFlush := -1
	for i, call := range c {
		if len(call) > 12 && call[:12] == "flush chain " {
			lastFlush = i
		}
	}
	for i, call := range c {
		if (len(call) > 11 && call[:11] == "delete set ") || (len(call) > 13 && call[:13] == "delete chain ") {
			if i < lastFlush {
				t.Fatalf("%q before all chains were flushed: %q", call, c)
			}
		}
	}
	got, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(got) != Fingerprint(Normalize(rs2)) {
		t.Fatalf("kernel after replace differs from desired")
	}

	// A changed base chain hook (priority here) is deleted and re-created.
	k.calls = nil
	rs3 := sampleRuleset()
	for i := range rs3.Chains {
		if rs3.Chains[i].Hook != "" {
			rs3.Chains[i].Priority--
		}
	}
	if err := a.Apply(ctx, rs3); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.calls, "delete chain nfsync prerouting") {
		t.Fatalf("base chain with a new priority not replaced: %q", k.calls)
	}
}

// When the table's contents cannot be listed, the full replace fails and
// the kernel keeps the previous ruleset (the agent retries).
func TestFullReplaceReadErrorKeepsKernel(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	rs := sampleRuleset()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	a.ForgetState()
	k.failList = errors.New("EPERM")
	rs2 := sampleRuleset()
	rs2.Sets[2].Elements = pfx("198.51.100.0/24")
	if err := a.Apply(ctx, rs2); err == nil {
		t.Fatal("apply succeeded without being able to list the table")
	}
	k.failList = nil
	got, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(got) != Fingerprint(Normalize(rs)) {
		t.Fatal("kernel changed")
	}
}

// A set whose properties change (size here) is rebuilt under a staging name
// and then under its final name, so that no rule ever looks up a set created
// in the same transaction; afterwards only the final name remains.
func TestFullReplaceStagesChangedSet(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	k.calls = nil
	rs := sampleRuleset()
	rs.Sets[2].Size = 2048
	rs.Sets[2].Elements = pfx("198.51.100.0/24", "203.0.113.0/24")
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	if st.Mode != ModeFull || st.Transactions != 4 {
		t.Fatalf("stats %+v, want a full replace in 4 transactions", st)
	}
	joined := strings.Join(k.calls, "\n")
	for _, want := range []string{"add set nfsync list_bad_v4__stage ", "delete set nfsync list_bad_v4\n", "add set nfsync list_bad_v4 ", "delete set nfsync list_bad_v4__stage"} {
		if !strings.Contains(joined+"\n", want) {
			t.Errorf("no %q in %q", want, k.calls)
		}
	}
	if len(k.sameTxLookups) > 0 {
		t.Fatalf("rules looked up sets created in the same transaction: %q", k.sameTxLookups)
	}
	got, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(got) != Fingerprint(Normalize(rs)) {
		t.Fatalf("kernel after replace differs from desired:\n%+v", got)
	}
	// And the next apply of the same ruleset is a noop.
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop {
		t.Fatalf("second apply %+v", st)
	}
}

// No apply path, from an empty kernel or over an existing table, adds a
// rule that looks up a named set created in the same transaction.
func TestNoSameTransactionSetLookups(t *testing.T) {
	ctx := context.Background()
	for _, disable := range []bool{false, true} {
		k := newFakeKernel()
		a := mustNew(t, Options{Dial: k.dial, DisableElementSync: disable})
		steps := []func(*ir.Ruleset){
			func(*ir.Ruleset) {},
			func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") },
			func(rs *ir.Ruleset) {
				rs.Sets = append(rs.Sets, ir.Set{Name: "list_new_v4", Family: ir.IPv4, Size: 1024, Elements: pfx("192.0.2.0/24")})
			},
			func(rs *ir.Ruleset) { rs.Sets[2].Size = 4096 },
		}
		for i, f := range steps {
			rs := sampleRuleset()
			f(rs)
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatalf("disable=%v step %d: %v", disable, i, err)
			}
		}
		if len(k.sameTxLookups) > 0 {
			t.Fatalf("disable=%v: %q", disable, k.sameTxLookups)
		}
	}
}
