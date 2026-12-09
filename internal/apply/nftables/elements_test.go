package nftables

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"

	"github.com/shadowdao/nfsync/internal/ir"
)

// appliedFake returns a fake kernel holding sampleRuleset (applied through a
// full replace) and an applier on it, with the call log cleared.
func appliedFake(t *testing.T, o Options) (*fakeKernel, *Applier) {
	t.Helper()
	k := newFakeKernel()
	o.Dial = k.dial
	a := mustNew(t, o)
	if err := a.Apply(context.Background(), sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	if m := a.LastApplyMode(); m != ModeFull {
		t.Fatalf("first apply mode %q, want full", m)
	}
	if st := a.LastApplyStats(); !o.DisableElementSync && st.Reason != "table does not exist" {
		t.Fatalf("first apply reason %q", st.Reason)
	}
	k.calls = nil
	return k, a
}

// checkInEffect asserts that the kernel holds rs and its marker.
func checkInEffect(t *testing.T, a *Applier, rs *ir.Ruleset) {
	t.Helper()
	ctx := context.Background()
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := Normalize(rs); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current:\n got %+v\nwant %+v", cur, want)
	}
	if g, err := a.Generation(ctx); err != nil || g != Fingerprint(rs) {
		t.Fatalf("Generation = %q, %v; want %q", g, err, Fingerprint(rs))
	}
	if a.LastGeneration() != Fingerprint(rs) {
		t.Fatalf("LastGeneration %q", a.LastGeneration())
	}
}

func TestElementSyncBatchShape(t *testing.T) {
	k, a := appliedFake(t, Options{ElementsPerMessage: 2})
	ctx := context.Background()
	apply := func(rs *ir.Ruleset, want []string) ApplyStats {
		t.Helper()
		k.calls = nil
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(k.calls, want) {
			t.Fatalf("batch:\n got %q\nwant %q", k.calls, want)
		}
		checkInEffect(t, a, rs)
		checkElementsExact(t, k, rs)
		return a.LastApplyStats()
	}
	marker := []string{"flush chain nfsync nfsync_meta", "add rule nfsync nfsync_meta n=1", "flush"}

	// Deltas: one interval added to list_bad_v4; list_bad_v6 gets its
	// first prefix (plus nft's leading zero end element).
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("0.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24", "255.255.255.255/32")
	rs.Sets[3].Elements = pfx("2001:db8:bad::/48")
	st := apply(rs, append([]string{
		"add elements nfsync list_bad_v4 n=2",
		"add elements nfsync list_bad_v6 n=2", // zero end, start
		"add elements nfsync list_bad_v6 n=1", // end
	}, marker...))
	if st.Mode != ModeElements || a.LastApplyMode() != ModeElements || st.Reason != "" ||
		st.SetsChanged != 2 || !reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4", "list_bad_v6"}) ||
		st.ElementsWritten != 2 || st.ElementsDeleted != 0 || st.RebuiltSets != nil {
		t.Fatalf("stats %+v", st)
	}

	// Deletions before additions: 0.0.0.0/8 goes (so the zero end element
	// comes back), 203.0.113.0/24 is replaced by the adjacent
	// 203.0.114.0/24 (disjoint, sharing a boundary key: still a delta, D22).
	rs.Sets[2].Elements = pfx("198.51.100.0/24", "203.0.114.0/24", "255.255.255.255/32")
	st = apply(rs, append([]string{
		"delete elements nfsync list_bad_v4 n=2", // 0.0.0.0, end 1.0.0.0
		"delete elements nfsync list_bad_v4 n=2", // 203.0.113.0, end 203.0.114.0
		"add elements nfsync list_bad_v4 n=2",    // zero end, 203.0.114.0
		"add elements nfsync list_bad_v4 n=1",    // end 203.0.115.0
	}, marker...))
	if st.ElementsWritten != 3 || st.ElementsDeleted != 2 || st.RebuiltSets != nil {
		t.Fatalf("stats %+v", st)
	}

	// More interval changes than the set will hold: still a delta, never
	// flush + refill (D19). Every old interval goes, two new disjoint ones
	// come.
	rs.Sets[2].Elements = pfx("192.0.2.0/24", "198.51.101.0/24")
	st = apply(rs, append([]string{
		"delete elements nfsync list_bad_v4 n=2", // 198.51.100.0, end 198.51.101.0
		"delete elements nfsync list_bad_v4 n=2", // 203.0.114.0, end 203.0.115.0
		"delete elements nfsync list_bad_v4 n=1", // 255.255.255.255 (no end)
		"add elements nfsync list_bad_v4 n=2",    // 192.0.2.0, end 192.0.3.0
		"add elements nfsync list_bad_v4 n=2",    // 198.51.101.0, end 198.51.102.0
	}, marker...))
	if st.Mode != ModeElements || st.ElementsWritten != 5 || st.ElementsDeleted != 3 || st.RebuiltSets != nil {
		t.Fatalf("stats %+v", st)
	}

	// Emptying a set: its intervals and nft's leading zero end element are
	// deleted; the set is not flushed.
	rs.Sets[3].Elements = nil
	st = apply(rs, append([]string{
		"delete elements nfsync list_bad_v6 n=2",
		"delete elements nfsync list_bad_v6 n=1",
	}, marker...))
	if st.Mode != ModeElements || st.ElementsWritten != 1 || st.ElementsDeleted != 1 {
		t.Fatalf("stats %+v", st)
	}

	// A delta whose deleted and added intervals overlap (192.0.2.0/24
	// shrinks to /25: its addresses would be deleted and re-added) is not
	// used: the set is rebuilt staged (D22).
	rs.Sets[2].Elements = pfx("192.0.2.0/25", "198.51.101.0/24")
	k.calls = nil
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st = a.LastApplyStats()
	if st.Mode != ModeFull || st.Transactions != 4 || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) ||
		!strings.Contains(st.Reason, "delta deletes 192.0.2.0-192.0.2.255 and adds 192.0.2.0-192.0.2.127, which overlap (D22)") {
		t.Fatalf("overlap: stats %+v", st)
	}
	checkInEffect(t, a, rs)
	checkElementsExact(t, k, rs)
}

// checkElementsExact asserts that the fake kernel's named sets hold exactly
// the elements compile writes for rs (keys and interval-end flags; element
// order and timeouts are not compared).
func checkElementsExact(t *testing.T, k *fakeKernel, rs *ir.Ruleset) {
	t.Helper()
	str := func(es []nft.SetElement) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = fmt.Sprintf("%x/%v", e.Key, e.IntervalEnd)
		}
		slices.Sort(out)
		return out
	}
	ft := k.tables[rs.Table]
	for _, s := range rs.Sets {
		i := slices.IndexFunc(ft.sets, func(fs *fakeSet) bool { return fs.set.Name == s.Name && !fs.set.Anonymous })
		if i < 0 {
			t.Fatalf("set %q missing", s.Name)
		}
		got, want := str(ft.sets[i].elems), str(prefixesToElements(s.Elements, nil, time.Time{}))
		if !slices.Equal(got, want) {
			t.Fatalf("set %q holds\n%q\nwant\n%q", s.Name, got, want)
		}
	}
}

func TestElementSyncNoopAndMarkerOnly(t *testing.T) {
	k, a := appliedFake(t, Options{})
	ctx := context.Background()
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	if len(k.calls) != 0 || a.LastApplyMode() != ModeNoop {
		t.Fatalf("noop: mode %q, calls %q", a.LastApplyMode(), k.calls)
	}
	if st := a.LastApplyStats(); st.SetsChanged != 0 || st.ElementsWritten != 0 {
		t.Fatalf("noop stats %+v", st)
	}

	// Same structure and elements in normal form, different fingerprint
	// (empty base chain policy normalizes to accept): only the marker is
	// rewritten.
	rs := sampleRuleset()
	rs.Chains[0].Policy = ir.None
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	want := []string{"flush chain nfsync nfsync_meta", "add rule nfsync nfsync_meta n=1", "flush"}
	if !reflect.DeepEqual(k.calls, want) || a.LastApplyMode() != ModeElements {
		t.Fatalf("marker only: mode %q, batch %q", a.LastApplyMode(), k.calls)
	}
	checkInEffect(t, a, rs)
}

func TestElementSyncFallbacks(t *testing.T) {
	tests := []struct {
		name   string
		opts   Options
		kernel func(k *fakeKernel)               // tamper with kernel state first
		mutate func(rs *ir.Ruleset)              // desired change
		reason string                            // substring of ApplyStats.Reason
		check  func(t *testing.T, k *fakeKernel) // extra checks
	}{
		{name: "disabled", opts: Options{DisableElementSync: true},
			mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: "disabled"},
		{name: "port change",
			mutate: func(rs *ir.Ruleset) {
				rs.Chains[1].Rules[6].Match.DPorts[0].From = 81
				rs.Chains[1].Rules[6].Match.DPorts[0].To = 81
			},
			reason: `structure differs: chain "inbound" rule 6 differs`},
		{name: "new policy", mutate: func(rs *ir.Ruleset) {
			rs.Sets = append(rs.Sets, ir.Set{Name: "list_x_v4", Family: ir.IPv4, Size: 1024})
			rs.Chains = append(rs.Chains, ir.Chain{Name: "pol_x", Rules: []ir.Rule{{Match: ir.Match{SrcSet: "list_x_v4"}, Verdict: ir.Drop}}})
			rs.Chains[1].Rules = append(rs.Chains[1].Rules, ir.Rule{Match: ir.Match{L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: 9, To: 9}}}, Verdict: ir.Jump, Target: "pol_x"})
		}, reason: "structure differs: 4 sets in the kernel, 5 desired"},
		{name: "set size growth", mutate: func(rs *ir.Ruleset) { rs.Sets[2].Size = 2048 }, reason: `structure differs: set 0: kernel "list_bad_v4" (family 4, size 1024), desired "list_bad_v4" (family 4, size 2048)`},
		{name: "set renamed", mutate: func(rs *ir.Ruleset) {
			rs.Sets[3].Name = "list_worse_v6"
			rs.Chains[2].Rules[1].Match.SrcSet = "list_worse_v6"
		}, reason: `desired "list_worse_v6"`},
		{name: "chain policy", mutate: func(rs *ir.Ruleset) { rs.Chains[0].Policy = ir.Drop }, reason: `structure differs: chain 2: kernel "prerouting"`},
		{name: "rule comment", mutate: func(rs *ir.Ruleset) { rs.Chains[2].Rules[2].Comment = "x" }, reason: `chain "pol_web" rule 2 differs`},
		{name: "set comment", mutate: func(rs *ir.Ruleset) { rs.Sets[0].Comment = "hello" }, reason: `set "safe_ssh_v4" comment differs`},
		{name: "elements exceed size", mutate: func(rs *ir.Ruleset) {
			rs.Sets[2].Elements = pfx("1.0.0.0/32", "1.0.0.2/32", "1.0.0.4/32", "1.0.0.6/32", "1.0.0.8/32") // 10 interval elements
			rs.Sets[2].Size = 8
		}, reason: "exceed its size 8"},
		{name: "elements exceed unchanged size", mutate: func(rs *ir.Ruleset) {
			var many []string
			for i := 0; i < 600; i++ {
				many = append(many, fmt.Sprintf("100.64.%d.%d/32", i/256, i%256))
			}
			rs.Sets[2].Elements = pfx(many...) // ~1200 interval elements, size stays 1024
		}, reason: "exceed its size 1024"},
		{name: "unrecognized rule", kernel: func(k *fakeKernel) {
			t := k.tables["nfsync"]
			t.rules["pol_web"] = append(t.rules["pol_web"], &nft.Rule{Exprs: []expr.Any{&expr.Log{}, &expr.Verdict{Kind: expr.VerdictAccept}}})
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: "1 unrecognized rule"},
		{name: "set with timeout flag", kernel: func(k *fakeKernel) {
			k.tables["nfsync"].sets[2].set.HasTimeout = true
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: `set "list_bad_v4": timeout flag differs (kernel true, desired false)`},
		{name: "set with default timeout", kernel: func(k *fakeKernel) {
			k.tables["nfsync"].sets[2].set.HasTimeout = true
			k.tables["nfsync"].sets[2].set.Timeout = time.Hour
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: `set "list_bad_v4": default timeout`},
		{name: "set not interval", kernel: func(k *fakeKernel) {
			k.tables["nfsync"].sets[0].set.Interval = false
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: `set "safe_ssh_v4": not an interval set`},
		{name: "marker chain missing", kernel: func(k *fakeKernel) {
			t := k.tables["nfsync"]
			t.chains = slices.DeleteFunc(t.chains, func(c *nft.Chain) bool { return c.Name == MetaChain })
			delete(t.rules, MetaChain)
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: "marker chain nfsync_meta missing"},
		{name: "table gone", kernel: func(k *fakeKernel) { delete(k.tables, "nfsync") },
			mutate: func(rs *ir.Ruleset) {}, reason: "table does not exist"},
		{name: "element batch rejected", kernel: func(k *fakeKernel) {
			n := 0
			k.beforeFlush = func() {
				if n++; n == 1 {
					k.failFlush = errors.New("ENOMEM")
				} else {
					k.failFlush = nil
				}
			}
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: "element delta rejected by the kernel (nftables: kernel rejected"},
		{name: "ruleset keeps changing", kernel: func(k *fakeKernel) {
			// Every third generation read (the check right before the
			// element batch is sent) sees a new generation.
			n := 0
			k.onRulesetGen = func() {
				if n++; n%3 == 0 {
					k.gen++
				}
			}
		}, mutate: func(rs *ir.Ruleset) { rs.Sets[2].Elements = pfx("198.51.100.0/24") }, reason: "element update failed: ruleset changed between reading and writing",
			check: func(t *testing.T, k *fakeKernel) {
				// Element batches only (each rewrites the marker); the
				// full replace that follows starts by flushing the chains.
				calls := k.calls[:slices.Index(k.calls, "flush chain nfsync prerouting")]
				if n := strings.Count(strings.Join(calls, "\n"), "flush chain nfsync nfsync_meta"); n != elementRetries {
					t.Errorf("%d element batches built, want %d", n, elementRetries)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k, a := appliedFake(t, tc.opts)
			if tc.kernel != nil {
				tc.kernel(k)
				// Tampering inside the table does not change the marker:
				// the drift check (which reads the table) makes the
				// applier forget its state; see TestElementSyncPlansFromMemory.
				a.ForgetState()
			}
			rs := sampleRuleset()
			tc.mutate(rs)
			err := a.Apply(context.Background(), rs)
			k.failList, k.onRulesetGen = nil, nil
			if err != nil { // the fake does not enforce set sizes
				t.Fatal(err)
			}
			st := a.LastApplyStats()
			if st.Mode != ModeFull || !strings.Contains(st.Reason, tc.reason) {
				t.Fatalf("mode %q reason %q, want full with %q", st.Mode, st.Reason, tc.reason)
			}
			if st.SetsChanged != len(st.ChangedSets) || st.ElementsWritten < st.ElementsDeleted {
				t.Errorf("stats %+v", st)
			}
			if strings.Contains(strings.Join(k.calls, "\n"), "flush set") {
				t.Errorf("a set was flushed: %q", k.calls)
			}
			// The (last) batch is a full replace.
			last := slices.Index(k.calls, "add chain nfsync prerouting base=true")
			if last < 0 || slices.Contains(k.calls, "delete table 1 nfsync") {
				t.Fatalf("no full replace in %q", k.calls)
			}
			if tc.check != nil {
				tc.check(t, k)
			}
			checkInEffect(t, a, rs)
		})
	}
}

// A single concurrent commit between planning and sending only causes a
// re-plan; the element path still runs.
func TestElementSyncReplansAfterRace(t *testing.T) {
	k, a := appliedFake(t, Options{})
	n := 0
	k.onRulesetGen = func() {
		if n++; n == 3 {
			k.gen++
		}
	}
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("198.51.100.0/24")
	if err := a.Apply(context.Background(), rs); err != nil {
		t.Fatal(err)
	}
	if a.LastApplyMode() != ModeElements {
		t.Fatalf("mode %q (%s)", a.LastApplyMode(), a.LastApplyStats().Reason)
	}
	// Only the second batch was flushed.
	if c := strings.Count(strings.Join(k.calls, "\n"), "flush chain nfsync nfsync_meta"); c != 2 || slices.Index(k.calls, "flush") != len(k.calls)-1 {
		t.Fatalf("calls %q", k.calls)
	}
	k.onRulesetGen = nil
	checkInEffect(t, a, rs)
}

// A failed element batch whose full-replace fallback also fails leaves the
// kernel and the applier's state unchanged.
func TestElementSyncBothPathsFail(t *testing.T) {
	k, a := appliedFake(t, Options{})
	k.failFlush = errors.New("EINVAL")
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("198.51.100.0/24")
	err := a.Apply(context.Background(), rs)
	var ae *ApplyError
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want ApplyError", err)
	}
	k.failFlush = nil
	checkInEffect(t, a, sampleRuleset())
	if a.LastApplyMode() != ModeFull { // stats of the last successful apply
		t.Fatalf("mode %q", a.LastApplyMode())
	}
}
