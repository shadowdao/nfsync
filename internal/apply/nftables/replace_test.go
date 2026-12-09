package nftables

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"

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

// The fake kernel's D19 check works: flushing a set a live rule looks up,
// or deleting all its elements and adding them back in one transaction, is
// recorded (and fails the package's tests via TestMain unless expected).
func TestFakeDetectsLiveRefill(t *testing.T) {
	ctx := context.Background()
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
	for _, mode := range []string{"flush", "delete all", "overlapping delta"} {
		k := newFakeKernel()
		k.expectViolations = true
		a := mustNew(t, Options{Dial: k.dial})
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if len(k.liveRefills) != 0 {
			t.Fatalf("%s: recorded after a plain apply: %q", mode, k.liveRefills)
		}
		p, err := compile(rs, Fingerprint(rs), time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		c, _ := k.dial(0)
		sp := p.set("list_bad_v4")
		s := *sp.set
		s.ID = 0
		switch mode {
		case "flush":
			c.FlushSet(&s)
		case "delete all":
			if err := c.SetDeleteElements(&s, sp.elements()); err != nil {
				t.Fatal(err)
			}
		case "overlapping delta":
			// 198.51.100.0/24 replaced by its first half (D22).
			if err := c.SetDeleteElements(&s, prefixesToElements(pfx("198.51.100.0/24"), nil, time.Time{})[1:]); err != nil {
				t.Fatal(err)
			}
			if err := c.SetAddElements(&s, prefixesToElements(pfx("198.51.100.0/25"), nil, time.Time{})[1:]); err != nil {
				t.Fatal(err)
			}
		}
		if mode != "overlapping delta" {
			if err := c.SetAddElements(&s, sp.elements()); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Flush(); err != nil {
			t.Fatal(err)
		}
		if len(k.liveRefills) == 0 || !strings.Contains(k.liveRefills[0], "list_bad_v4") {
			t.Fatalf("%s: recorded %q", mode, k.liveRefills)
		}
	}
}

// A full replace keeps the sets whose properties are unchanged and updates
// them by delta in the swap transaction (D19): no set is flushed or
// rebuilt, nothing is created, one transaction. Unchanged sets are not
// written at all.
func TestFullReplaceUpdatesKeptSetsByDelta(t *testing.T) {
	for _, disable := range []bool{false, true} {
		for _, forget := range []bool{false, true} {
			k := newFakeKernel()
			a := mustNew(t, Options{Dial: k.dial, DisableElementSync: disable})
			ctx := context.Background()
			if err := a.Apply(ctx, sampleRuleset()); err != nil {
				t.Fatal(err)
			}
			if forget {
				a.ForgetState()
			}
			k.calls = nil
			rs := sampleRuleset()
			// 0.0.0.0/8 goes, 198.51.100.0/24 comes: disjoint (D22).
			rs.Sets[2].Elements = pfx("198.51.100.0/24", "203.0.113.0/24", "255.255.255.255/32")
			rs.Chains[1].Rules = rs.Chains[1].Rules[:len(rs.Chains[1].Rules)-1] // structural change
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatal(err)
			}
			st := a.LastApplyStats()
			joined := strings.Join(k.calls, "\n")
			if st.Mode != ModeFull || st.Transactions != 1 || st.RebuiltSets != nil ||
				!slices.Equal(st.ChangedSets, []string{"list_bad_v4"}) || st.ElementsDeleted == 0 ||
				strings.Contains(joined, "flush set") || strings.Contains(joined, "add set nfsync list_") {
				t.Fatalf("disable=%v forget=%v: stats %+v calls %q", disable, forget, st, k.calls)
			}
			checkInEffect(t, a, rs)
			checkElementsExact(t, k, rs)
		}
	}
}

// Without known contents (a transaction committed between reading the
// table and the replace), kept sets are rebuilt under a staging name rather
// than updated by a delta planned against a stale state.
func TestFullReplaceRebuildsWhenStateStale(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("198.51.100.0/24")
	rs.Chains[1].Rules = rs.Chains[1].Rules[:len(rs.Chains[1].Rules)-1]
	// The plan reads the generation via snapshotGen (twice); the replace's
	// inventory read then sees a new one.
	n := 0
	k.onRulesetGen = func() {
		if n++; n == 3 {
			k.gen++
		}
	}
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	k.onRulesetGen = nil
	st := a.LastApplyStats()
	if st.Mode != ModeFull || st.Transactions != 4 || len(st.RebuiltSets) != len(rs.Sets) ||
		strings.Contains(strings.Join(k.calls, "\n"), "flush set") {
		t.Fatalf("stats %+v", st)
	}
	checkInEffect(t, a, rs)
	checkElementsExact(t, k, rs)
}

// A delta inside a full replace that the kernel rejects (the table was
// edited behind the marker) restarts the replace without known contents:
// every kept set is rebuilt.
func TestFullReplaceDeltaRejectedRebuilds(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	start := sampleRuleset()
	start.Sets[2].Elements = pfx("10.0.0.1/32", "198.51.100.0/24")
	if err := a.Apply(ctx, start); err != nil {
		t.Fatal(err)
	}
	fs := k.tables["nfsync"].sets[2]
	fs.elems = slices.DeleteFunc(fs.elems, func(e nft.SetElement) bool {
		a := netip.AddrFrom4([4]byte(e.Key))
		return a == netip.MustParseAddr("10.0.0.1") || a == netip.MustParseAddr("10.0.0.2")
	})
	fs.deadlines = fs.deadlines[:len(fs.elems)]
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("198.51.100.0/24")
	rs.Chains[1].Rules = rs.Chains[1].Rules[:len(rs.Chains[1].Rules)-1]
	k.calls = nil
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	if st.Mode != ModeFull || len(st.RebuiltSets) != len(rs.Sets) || !strings.Contains(st.Reason, "restarted rebuilding every kept set") ||
		strings.Contains(strings.Join(k.calls, "\n"), "flush set") {
		t.Fatalf("stats %+v calls %q", st, k.calls)
	}
	checkInEffect(t, a, rs)
	checkElementsExact(t, k, rs)
}

// A replace whose swap transaction is rejected deletes the sets its first
// transaction created (here the staging set of a resized set), so the
// table is left as it was.
func TestFullReplaceFailedSwapLeavesNoSets(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	n := 0
	k.beforeFlush = func() {
		n++
		k.failFlush = nil
		if n == 2 { // the swap after the staging set was created
			k.failFlush = errors.New("ELOOP")
		}
	}
	rs := sampleRuleset()
	rs.Sets[2].Size = 2048
	if err := a.Apply(ctx, rs); err == nil {
		t.Fatal("apply succeeded")
	}
	k.beforeFlush, k.failFlush = nil, nil
	for _, fs := range k.tables["nfsync"].sets {
		if strings.HasSuffix(fs.set.Name, stageSuffix) {
			t.Fatalf("set %s left behind; calls %q", fs.set.Name, k.calls)
		}
	}
	checkInEffect(t, a, sampleRuleset())
}
