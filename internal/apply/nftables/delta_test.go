package nftables

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
)

// deltaRuleset is sampleRuleset with list_bad_v4 = v4 and list_bad_v6 = v6.
func deltaRuleset(v4, v6 []netip.Prefix) *ir.Ruleset {
	rs := sampleRuleset()
	rs.Sets[2].Elements, rs.Sets[3].Elements = v4, v6
	return rs
}

// Interval shapes around one address: C = 10.99.0.3 is denied in every
// state while its covering interval changes shape (merged with its
// neighbours, split, neighbours moving), next to padding. A transition
// that deletes and adds intervals sharing an address (C's interval
// reshaped) rebuilds the set (D22); the others are deltas. Either way the
// kernel must end up holding exactly compile's encoding, whether the update
// was planned from memory or from the kernel read-back.
func TestElementDeltaShapes(t *testing.T) {
	pad := manyV4([4]byte{100, 64, 0, 0}, 20)
	v4 := func(ps ...string) []netip.Prefix {
		l := lists.Normalize(append(pfx(ps...), pad...))
		return l.V4
	}
	states := [][]netip.Prefix{
		v4("10.99.0.3/32", "10.99.0.5/32"),
		v4("10.99.0.2/32", "10.99.0.3/32", "10.99.0.4/32"), // 10.99.0.2/31 + 10.99.0.4/32: C's interval is now .2-.3
		v4("10.99.0.3/32", "10.99.0.4/32"),                 // .3 and .4 separate, adjacent
		v4("10.99.0.0/30", "10.99.0.4/32"),                 // merged into the /30
		v4("10.99.0.3/32", "10.99.0.7/32"),
		v4("10.99.0.0/29"), // one interval covering all of them
		v4("10.99.0.3/32"),
		v4("0.0.0.0/8", "10.99.0.3/32"), // starts at the zero key: no leading end element
		v4("0.0.0.1/32", "10.99.0.3/32"),
		v4("10.99.0.3/32", "255.255.255.255/32"), // reaches the top: no end element
		v4("10.99.0.3/32", "255.255.255.254/31"),
		v4("10.99.0.3/32", "128.0.0.0/1"),
		v4("10.99.0.2/31", "10.99.0.4/31"),
	}
	c := netip.MustParseAddr("10.99.0.3")
	deltas, rebuilds := 0, 0
	defer func() {
		if deltas == 0 || rebuilds == 0 {
			t.Errorf("%d deltas, %d rebuilds: the shapes do not exercise both", deltas, rebuilds)
		}
	}()
	for _, forget := range []bool{false, true} {
		k := newFakeKernel()
		a := mustNew(t, Options{Dial: k.dial})
		ctx := context.Background()
		for round := range 2 {
			for i, l := range states {
				if !slices.ContainsFunc(l, func(p netip.Prefix) bool { return p.Contains(c) }) {
					t.Fatalf("state %d does not deny C", i)
				}
				rs := deltaRuleset(l, nil)
				if forget {
					a.ForgetState()
				}
				if err := a.Apply(ctx, rs); err != nil {
					t.Fatalf("forget=%v state %d: %v", forget, i, err)
				}
				st := a.LastApplyStats()
				first := round == 0 && i == 0
				delta := st.Mode == ModeElements && st.RebuiltSets == nil && st.ElementsWritten <= 2*len(l)
				rebuild := st.Mode == ModeFull && st.Transactions == 4 && strings.Contains(st.Reason, "overlap (D22)")
				if !first && !delta && !rebuild {
					t.Fatalf("forget=%v state %d: stats %+v", forget, i, st)
				}
				if delta {
					deltas++
				}
				if rebuild {
					rebuilds++
				}
				checkInEffect(t, a, rs)
				checkElementsExact(t, k, rs)
			}
		}
	}
}

// Random lists over a small address space, applied in sequence: every
// update is a delta (also when it replaces every interval) unless its
// deleted and added intervals overlap (then the set is rebuilt, D22),
// planned from memory or the kernel, and the kernel holds exactly compile's
// encoding and Current matches. The fake kernel fails the run if a set a rule looks up
// is ever flushed or has all its elements deleted and re-added (TestMain).
func TestElementDeltaRandom(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	randList := func() ([]netip.Prefix, []netip.Prefix) {
		var ps []netip.Prefix
		for range rng.IntN(40) {
			var b [4]byte
			switch rng.IntN(4) {
			case 0:
				b = [4]byte{0, 0, 0, byte(rng.IntN(16))}
			case 1:
				b = [4]byte{255, 255, 255, byte(240 + rng.IntN(16))}
			default:
				b = [4]byte{10, 0, byte(rng.IntN(2)), byte(rng.IntN(64))}
			}
			ps = append(ps, netip.PrefixFrom(netip.AddrFrom4(b), 24+rng.IntN(9)).Masked())
		}
		for range rng.IntN(6) {
			ps = append(ps, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(rng.IntN(8))}), 125+rng.IntN(4)).Masked())
		}
		l := lists.Normalize(ps)
		return l.V4, l.V6
	}
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	deltas, whole, rebuilds := 0, 0, 0
	for i := range 400 {
		v4, v6 := randList()
		if i%3 == 0 && i > 0 { // small change of the previous state instead
			cur := a.mem.rs
			v4 = slices.Clone(setByName(t, cur, "list_bad_v4").Elements)
			if len(v4) > 0 {
				j := rng.IntN(len(v4))
				v4 = slices.Delete(v4, j, j+1)
			}
			l := lists.Normalize(append(v4, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 1, byte(rng.IntN(256))}), 32)))
			v4, v6 = l.V4, setByName(t, cur, "list_bad_v6").Elements
		}
		if i%5 == 0 {
			a.ForgetState()
		}
		rs := deltaRuleset(v4, v6)
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		st := a.LastApplyStats()
		if i > 0 && st.Mode == ModeFull {
			if !strings.Contains(st.Reason, "overlap (D22)") || st.RebuiltSets == nil {
				t.Fatalf("step %d: full replace (%s)", i, st.Reason)
			}
			rebuilds++
			checkInEffect(t, a, rs)
			checkElementsExact(t, k, rs)
			continue
		}
		if st.Mode != ModeElements && i > 0 || st.RebuiltSets != nil {
			t.Fatalf("step %d: stats %+v", i, st)
		}
		deltas += st.SetsChanged
		if st.ElementsDeleted > 0 && st.ElementsWritten >= 2*st.ElementsDeleted && i > 0 {
			whole++ // at least as many adds as deletes: typically everything replaced
		}
		checkInEffect(t, a, rs)
		checkElementsExact(t, k, rs)
	}
	if deltas < 100 || whole < 20 || rebuilds < 50 {
		t.Fatalf("%d set deltas, %d large ones, %d rebuilds: the test does not exercise all", deltas, whole, rebuilds)
	}
	t.Logf("%d set deltas (%d large), %d rebuilds (D22)", deltas, whole, rebuilds)
}

// Planned from the kernel, the delta is computed against the intervals as
// the kernel holds them, even when they are not what compile writes (a
// range added by hand).
func TestElementDeltaAgainstKernelShapes(t *testing.T) {
	k, a := appliedFake(t, Options{})
	ctx := context.Background()
	pad := manyV4([4]byte{100, 64, 0, 0}, 20)
	rs := deltaRuleset(append(pfx("10.0.0.0/31", "10.0.0.2/32"), pad...), nil)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	// Merge 10.0.0.0/31 and 10.0.0.2/32 into one interval by hand: the
	// prefixes read back are unchanged.
	fs := k.tables["nfsync"].sets[2]
	fs.elems = slices.DeleteFunc(fs.elems, func(e nft.SetElement) bool {
		return netip.AddrFrom4([4]byte(e.Key)) == netip.MustParseAddr("10.0.0.2")
	})
	fs.deadlines = fs.deadlines[:len(fs.elems)]
	a.ForgetState()
	// The merged range goes, 10.0.0.8 comes (disjoint, so a delta, D22).
	next := deltaRuleset(append(pfx("10.0.0.8/32"), pad...), nil)
	k.calls = nil
	if err := a.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	// Delete the merged interval as the kernel holds it, add .8.
	if st.Mode != ModeElements || st.Planned != PlannedKernel || st.RebuiltSets != nil || st.ElementsDeleted != 1 || st.ElementsWritten != 2 {
		t.Fatalf("stats %+v, calls %q", st, k.calls)
	}
	checkInEffect(t, a, next)
	checkElementsExact(t, k, next)
}

// An element deleted behind the marker's back makes the kernel reject the
// delta (ENOENT); the changed set is then rebuilt by a full replace (staging
// name, D16), never flushed and refilled (D19).
func TestElementDeltaRejectedRebuildsSet(t *testing.T) {
	k, a := appliedFake(t, Options{})
	ctx := context.Background()
	pad := manyV4([4]byte{100, 64, 0, 0}, 20)
	rs := deltaRuleset(append(pfx("10.0.0.1/32"), pad...), nil)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	fs := k.tables["nfsync"].sets[2]
	fs.elems = slices.DeleteFunc(fs.elems, func(e nft.SetElement) bool {
		a := netip.AddrFrom4([4]byte(e.Key))
		return a == netip.MustParseAddr("10.0.0.1") || a == netip.MustParseAddr("10.0.0.2")
	})
	fs.deadlines = fs.deadlines[:len(fs.elems)]
	next := deltaRuleset(append(pfx("10.0.0.3/32"), pad...), nil)
	k.calls = nil
	if err := a.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	if st.Mode != ModeFull || st.Planned != PlannedMemory || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) ||
		!reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4"}) || st.Transactions != 4 ||
		!strings.HasPrefix(st.Reason, "element delta rejected by the kernel (") || !strings.Contains(st.Reason, "ENOENT") {
		t.Fatalf("stats %+v", st)
	}
	joined := strings.Join(k.calls, "\n")
	if n := strings.Count(joined, "\nflush\n") + 1; n != 5 || strings.Contains(joined, "flush set") ||
		!strings.Contains(joined, "add set nfsync list_bad_v4__stage ") {
		t.Fatalf("calls %q", k.calls)
	}
	checkInEffect(t, a, next)
	checkElementsExact(t, k, next)
}

// Expiring elements: an expiry change is a delete + add of that interval;
// a set with an element that expired, or expires within deltaExpiryGuard,
// is rebuilt by a full replace under a staging name (the kernel may still
// hold the expired element, which a delete would not find and an add would
// collide with; a flush + refill is never used, D19); after the guard the
// delta path returns.
func TestElementDeltaExpiry(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: t0}
	pad := manyV4([4]byte{100, 64, 0, 0}, 20)
	p1, p2 := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	timed := func(exp1 time.Time, extra ...netip.Prefix) *ir.Ruleset {
		rs := deltaRuleset(slices.Concat(pfx("198.51.100.0/24", "203.0.113.0/24"), extra, pad), nil)
		rs.Sets[2].Elements = lists.Normalize(rs.Sets[2].Elements).V4
		rs.Sets[2].Expires = map[netip.Prefix]time.Time{p1: exp1, p2: t0.Add(24 * time.Hour)}
		return rs
	}
	for _, forget := range []bool{false, true} {
		clk.t = t0
		k := newFakeKernel()
		k.clock = clk.now
		k.gcAfter = deltaExpiryGuard / 2 // a slow garbage collector, still within the guard
		a := mustNew(t, Options{Dial: k.dial, Now: clk.now})
		step := func(name string, rs *ir.Ruleset, rebuilt bool, written int) {
			t.Helper()
			if forget {
				a.ForgetState()
			}
			k.calls = nil
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatalf("forget=%v %s: %v", forget, name, err)
			}
			st := a.LastApplyStats()
			ok := st.Mode == ModeElements && st.RebuiltSets == nil
			if rebuilt {
				ok = st.Mode == ModeFull && reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) && st.Transactions == 4 &&
					strings.Contains(st.Reason, `set "list_bad_v4" rebuilt: `)
			}
			if !ok || (written >= 0 && st.ElementsWritten != written) {
				t.Fatalf("forget=%v %s: stats %+v calls %q", forget, name, st, k.calls)
			}
			checkInEffect(t, a, ir.Unexpired(rs, clk.now()))
		}
		if err := a.Apply(ctx, timed(t0.Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		clk.add(time.Minute)
		step("expiry changed", timed(t0.Add(2*time.Hour)), true, -1) // p1 deleted + re-added would overlap: rebuilt (D22)
		clk.add(time.Minute)
		step("prefix added", timed(t0.Add(2*time.Hour), netip.MustParsePrefix("10.0.0.0/32")), false, 1)

		// p1 expires within the guard: its set is rebuilt.
		clk.t = t0.Add(2*time.Hour - deltaExpiryGuard/2)
		step("expiring soon", timed(t0.Add(2*time.Hour)), true, -1)
		// p1 expired but is not collected yet: it is still in the
		// kernel. The same input drops it; the set is unchanged, only the
		// marker is written.
		clk.t = t0.Add(2*time.Hour + time.Second)
		step("expired", timed(t0.Add(2*time.Hour)), false, 0)
		// Re-adding p1 (new expiry) right after: a delta would collide
		// with the expired element still in the kernel.
		step("re-added after expiry", timed(t0.Add(5*time.Hour)), true, -1)
		checkElementsExact(t, k, timed(t0.Add(5*time.Hour)))
		// Expire p1 again, then change the set after the guard passed:
		// the fake still holds the expired element until it collects it.
		clk.t = t0.Add(5*time.Hour + time.Second)
		step("expired again", timed(t0.Add(5*time.Hour)), false, 0)
		// Once the guard has passed (and the kernel collected p1), adding
		// it back is a delta.
		clk.add(2 * deltaExpiryGuard)
		step("re-added after the guard", timed(t0.Add(9*time.Hour)), false, 1)
		checkElementsExact(t, k, timed(t0.Add(9*time.Hour)))
		// Nothing expired or expiring: deltas again.
		clk.add(time.Minute)
		step("delta again", timed(t0.Add(9*time.Hour), netip.MustParsePrefix("10.0.0.1/32")), false, 1)
	}
}

// elementCount predicts the encoded element count without encoding.
func TestSetProgramElementCount(t *testing.T) {
	for _, ps := range [][]netip.Prefix{
		nil,
		pfx("0.0.0.0/0"),
		pfx("0.0.0.0/8", "255.255.255.255/32"),
		pfx("10.0.0.0/8", "11.0.0.0/8"),
		pfx("::/0"),
		pfx("2001:db8::/32", "ffff::/16"),
		manyV4([4]byte{1, 2, 3, 4}, 100),
	} {
		sp := &setProgram{prefixes: ps}
		if got, want := sp.elementCount(), len(prefixesToElements(ps, nil, time.Time{})); got != want {
			t.Errorf("%v: elementCount %d, encoded %d", ps, got, want)
		}
		if got, want := len(sp.elements()), sp.elementCount(); got != want {
			t.Errorf("%v: elements %d, count %d", ps, got, want)
		}
	}
}

func TestDeltaPolicy(t *testing.T) {
	for rel, want := range map[string]bool{
		"4.18.0-553.el8_10.x86_64": false,
		"4.19.0":                   false,
		"3.10.0-1160.el7.x86_64":   false,
		"5.0.0":                    true,
		"5.14.0-503.el9.aarch64":   true,
		"6.1.0-28-cloud-amd64":     true,
		"7.3.7-2-cachyos":          true,
		"":                         false,
		"garbage":                  false,
	} {
		if got := deltaPolicy(rel); got != want {
			t.Errorf("deltaPolicy(%q) = %v, want %v", rel, got, want)
		}
	}
}

const oldKernel = "4.18.0-553.el8_10.x86_64"

// On a kernel before 5.0 (D21) no element is ever written to a set a rule
// looks up: a changed set is rebuilt staged (full replace, 4 transactions),
// in the element path and in a full replace; unchanged sets are not
// touched, a marker-only change stays an element update, and an unchanged
// ruleset stays a no-op that writes nothing.
func TestOldKernelRebuildsChangedSets(t *testing.T) {
	ctx := context.Background()
	for _, disable := range []bool{false, true} {
		k := newFakeKernel()
		k.noLiveWrites = true
		a := mustNew(t, Options{Dial: k.dial, KernelRelease: oldKernel, DisableElementSync: disable})
		if a.deltaSafe {
			t.Fatal("deltaSafe on 4.18")
		}
		apply := func(rs *ir.Ruleset) ApplyStats {
			t.Helper()
			k.calls = nil
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatal(err)
			}
			checkInEffect(t, a, rs)
			checkElementsExact(t, k, rs)
			return a.LastApplyStats()
		}
		apply(sampleRuleset())
		if !disable {
			if st := apply(sampleRuleset()); st.Mode != ModeNoop || len(k.calls) != 0 {
				t.Fatalf("unchanged: stats %+v calls %q", st, k.calls)
			}
			marker := sampleRuleset()
			marker.Chains[0].Policy = ir.None // same structure and elements, new fingerprint
			if st := apply(marker); st.Mode != ModeElements || st.SetsChanged != 0 || len(k.calls) != 3 {
				t.Fatalf("marker only: stats %+v calls %q", st, k.calls)
			}
		}
		rs := sampleRuleset()
		rs.Sets[2].Elements = pfx("198.51.100.0/24", "203.0.113.0/25")
		st := apply(rs)
		joined := strings.Join(k.calls, "\n")
		if st.Mode != ModeFull || st.Transactions != 4 || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) ||
			!reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4"}) || st.ElementsDeleted != 0 ||
			strings.Contains(joined, "add set nfsync list_bad_v6") || strings.Contains(joined, "elements nfsync list_bad_v6") {
			t.Fatalf("disable=%v one set changed: stats %+v calls %q", disable, st, k.calls)
		}
		if !disable && !strings.Contains(st.Reason, "kernel "+oldKernel+" < 5.0: element deltas not leak-safe, rebuilding") {
			t.Fatalf("reason %q", st.Reason)
		}
		if !disable {
			if st := apply(rs); st.Mode != ModeNoop || len(k.calls) != 0 {
				t.Fatalf("unchanged after rebuild: stats %+v calls %q", st, k.calls)
			}
			a.ForgetState()
			if st := apply(rs); st.Mode != ModeNoop || st.Planned != PlannedKernel || len(k.calls) != 0 {
				t.Fatalf("unchanged, kernel plan: stats %+v calls %q", st, k.calls)
			}
		}
		// Structure and two sets' elements change: both rebuilt, the
		// others untouched.
		rs.Sets[2].Elements = pfx("198.51.100.0/24")
		rs.Sets[3].Elements = pfx("2001:db8:bad::/48")
		rs.Chains[1].Rules = rs.Chains[1].Rules[:len(rs.Chains[1].Rules)-1]
		st = apply(rs)
		if st.Mode != ModeFull || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4", "list_bad_v6"}) || st.Transactions != 4 ||
			strings.Contains(strings.Join(k.calls, "\n"), "safe_") {
			t.Fatalf("disable=%v structure + two sets: stats %+v calls %q", disable, st, k.calls)
		}
	}
}

// Expiring elements on a kernel before 5.0: a rebuilt set carries the
// per-element timeouts; an element expiring is a marker-only update (the
// kernel removed it), not a rebuild; nothing churns afterwards.
func TestOldKernelRebuildKeepsTimeouts(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: t0}
	k := newFakeKernel()
	k.noLiveWrites = true
	k.clock = clk.now
	k.gcAfter = time.Second
	a := mustNew(t, Options{Dial: k.dial, Now: clk.now, KernelRelease: oldKernel})
	p1 := netip.MustParsePrefix("198.51.100.0/24")
	timed := func(exp time.Time) *ir.Ruleset {
		rs := deltaRuleset(pfx("198.51.100.0/24", "203.0.113.0/24"), nil)
		// 203.0.113.0/24 expires much later: the set keeps its timeout
		// flag after p1 expired.
		rs.Sets[2].Expires = map[netip.Prefix]time.Time{p1: exp, netip.MustParsePrefix("203.0.113.0/24"): t0.Add(24 * time.Hour)}
		return rs
	}
	deadline := func() time.Time {
		t.Helper()
		for _, fs := range k.tables["nfsync"].sets {
			if fs.set.Name == "list_bad_v4" {
				for i, e := range fs.elems {
					if !e.IntervalEnd && bytes.Equal(e.Key, []byte{198, 51, 100, 0}) {
						return fs.deadlines[i]
					}
				}
			}
		}
		t.Fatal("p1 not in the kernel")
		return time.Time{}
	}
	if err := a.Apply(ctx, timed(t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Minute)
	if err := a.Apply(ctx, timed(t0.Add(2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeFull || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) {
		t.Fatalf("expiry change: %+v", st)
	}
	if d := deadline(); !d.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("p1 expires at %v in the kernel, want %v", d, t0.Add(2*time.Hour))
	}
	clk.t = t0.Add(2*time.Hour + 5*time.Second)
	for i, want := range []string{ModeElements, ModeNoop} {
		k.calls = nil
		if err := a.Apply(ctx, timed(t0.Add(2*time.Hour))); err != nil {
			t.Fatal(err)
		}
		if st := a.LastApplyStats(); st.Mode != want || st.RebuiltSets != nil || st.SetsChanged != 0 {
			t.Fatalf("after expiry, pass %d: %+v calls %q", i, st, k.calls)
		}
		checkInEffect(t, a, ir.Unexpired(timed(t0.Add(2*time.Hour)), clk.now()))
	}
}

// Random sequences on a kernel before 5.0: every apply ends exactly as
// desired, and the fake kernel (noLiveWrites) records no element written to
// a set a rule looks up (TestMain fails the run otherwise).
func TestOldKernelRandomNeverWritesLiveSets(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	k := newFakeKernel()
	k.noLiveWrites = true
	a := mustNew(t, Options{Dial: k.dial, KernelRelease: oldKernel})
	ctx := context.Background()
	rebuilt := 0
	for i := range 150 {
		var ps []netip.Prefix
		for range rng.IntN(20) {
			ps = append(ps, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(2)), byte(rng.IntN(64))}), 28+rng.IntN(5)).Masked())
		}
		if i%4 == 0 && i > 0 {
			ps = slices.Clone(setByName(t, a.mem.rs, "list_bad_v4").Elements) // unchanged
		}
		if i%7 == 0 {
			a.ForgetState()
		}
		rs := deltaRuleset(lists.Normalize(ps).V4, nil)
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		st := a.LastApplyStats()
		if i > 0 && st.Mode == ModeElements && st.SetsChanged > 0 {
			t.Fatalf("step %d: delta on 4.18: %+v", i, st)
		}
		rebuilt += len(st.RebuiltSets)
		checkInEffect(t, a, rs)
		checkElementsExact(t, k, rs)
	}
	if len(k.liveRefills) > 0 || rebuilt < 50 {
		t.Fatalf("%d rebuilds; live writes %q", rebuilt, k.liveRefills)
	}
}

// Current and Generation wait for an Apply of the same Applier in flight:
// they never return an intermediate state of a staged set rebuild (D22).
func TestReadsWaitForApply(t *testing.T) {
	ctx := context.Background()
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("0.0.0.0/8", "203.0.113.0/25", "255.255.255.255/32") // overlap: rebuilt
	type read struct {
		cur *ir.Ruleset
		gen string
	}
	reads := make(chan read, 8)
	flushes := 0
	k.beforeFlush = func() {
		flushes++
		if flushes != 2 { // between the rebuild's transactions
			return
		}
		go func() {
			g, err1 := a.Generation(ctx)
			cur, err2 := a.Current(ctx)
			if err1 != nil || err2 != nil {
				t.Errorf("read: %v %v", err1, err2)
			}
			reads <- read{cur, g}
		}()
		time.Sleep(20 * time.Millisecond) // let a read that does not wait see this state
	}
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	k.beforeFlush = nil
	if st := a.LastApplyStats(); st.Transactions != 4 || st.RebuiltSets == nil {
		t.Fatalf("stats %+v", st)
	}
	r := <-reads
	if r.gen != Fingerprint(rs) || !reflect.DeepEqual(r.cur, Normalize(rs)) {
		t.Fatalf("read during Apply saw gen %q, ruleset %+v", r.gen, r.cur)
	}
}
