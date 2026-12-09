package nftables

import (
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
// neighbours, split, neighbours moving), next to padding that keeps the
// delta below the refill threshold. Every transition must be a delta, and
// the kernel must end up holding exactly compile's encoding, whether the
// update was planned from memory or from the kernel read-back.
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
				if !first && (st.Mode != ModeElements || st.RefilledSets != nil || st.ElementsWritten > 2*len(l)) {
					t.Fatalf("forget=%v state %d: stats %+v", forget, i, st)
				}
				checkInEffect(t, a, rs)
				checkElementsExact(t, k, rs)
			}
		}
	}
}

// Random lists over a small address space, applied in sequence: whatever
// path each update takes (delta or refill, planned from memory or the
// kernel), the kernel holds exactly compile's encoding and Current matches.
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
	deltas, refills := 0, 0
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
		if st.Mode == ModeFull && i > 0 {
			t.Fatalf("step %d: full replace (%s)", i, st.Reason)
		}
		refills += len(st.RefilledSets)
		deltas += st.SetsChanged - len(st.RefilledSets)
		checkInEffect(t, a, rs)
		checkElementsExact(t, k, rs)
	}
	if deltas < 100 || refills < 50 {
		t.Fatalf("%d set deltas, %d refills: the test does not exercise both", deltas, refills)
	}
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
	next := deltaRuleset(append(pfx("10.0.0.0/31", "10.0.0.2/32", "10.0.0.8/32"), pad...), nil)
	k.calls = nil
	if err := a.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	// Delete the merged interval, add .0/31, .2 and .8.
	if st.Mode != ModeElements || st.Planned != PlannedKernel || st.RefilledSets != nil || st.ElementsDeleted != 1 || st.ElementsWritten != 4 {
		t.Fatalf("stats %+v, calls %q", st, k.calls)
	}
	checkInEffect(t, a, next)
	checkElementsExact(t, k, next)
}

// An element deleted behind the marker's back makes the kernel reject the
// delta (ENOENT); the same update is then sent as flush + refill.
func TestElementDeltaRejectedFallsBackToRefill(t *testing.T) {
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
	if st.Mode != ModeElements || st.Planned != PlannedMemory || !reflect.DeepEqual(st.RefilledSets, []string{"list_bad_v4"}) ||
		!strings.HasPrefix(st.Reason, "element delta rejected by the kernel (") || !strings.Contains(st.Reason, "ENOENT") {
		t.Fatalf("stats %+v", st)
	}
	if n := strings.Count(strings.Join(k.calls, "\n"), "\nflush\n") + 1; n != 2 || !slices.Contains(k.calls, "flush set nfsync list_bad_v4") {
		t.Fatalf("calls %q", k.calls)
	}
	checkInEffect(t, a, next)
	checkElementsExact(t, k, next)
}

// Expiring elements: an expiry change is a delete + add of that interval;
// a set with an element that expired, or expires within deltaExpiryGuard,
// is refilled (the kernel may still hold the expired element, which a
// delete would not find and an add would collide with); after the guard
// the delta path returns.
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
		step := func(name string, rs *ir.Ruleset, refilled bool, written int) {
			t.Helper()
			if forget {
				a.ForgetState()
			}
			k.calls = nil
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatalf("forget=%v %s: %v", forget, name, err)
			}
			st := a.LastApplyStats()
			if st.Mode != ModeElements || (st.RefilledSets != nil) != refilled || (written >= 0 && st.ElementsWritten != written) {
				t.Fatalf("forget=%v %s: stats %+v calls %q", forget, name, st, k.calls)
			}
			checkInEffect(t, a, ir.Unexpired(rs, clk.now()))
		}
		if err := a.Apply(ctx, timed(t0.Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		clk.add(time.Minute)
		step("expiry changed", timed(t0.Add(2*time.Hour)), false, 2) // delete + add of p1
		clk.add(time.Minute)
		step("prefix added", timed(t0.Add(2*time.Hour), netip.MustParsePrefix("10.0.0.0/32")), false, 1)

		// p1 expires within the guard: its set is refilled.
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
		// the fake still holds the expired element, so the memory plan
		// must refill; the kernel plan sees its stray end element.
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
