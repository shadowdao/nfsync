package nftables

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Element updates after a successful apply are planned from memory: only
// the marker is read, not the table.
func TestElementSyncPlansFromMemory(t *testing.T) {
	k, a := appliedFake(t, Options{})
	ctx := context.Background()
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("198.51.100.0/24")
	k.reads = 0
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	if st.Mode != ModeElements || st.Planned != PlannedMemory || k.reads != 0 {
		t.Fatalf("stats %+v, %d set reads", st, k.reads)
	}
	if !reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4"}) {
		t.Fatalf("changed %v", st.ChangedSets)
	}
	checkInEffect(t, a, rs)

	// Same again: noop, still without reading the table.
	k.reads = 0
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop || st.Planned != PlannedMemory || k.reads != 0 {
		t.Fatalf("stats %+v, %d set reads", st, k.reads)
	}

	// Another writer replaced the table (different marker): plan from the
	// kernel.
	other := mustNew(t, Options{Dial: k.dial})
	rs2 := sampleRuleset()
	rs2.Sets[3].Elements = pfx("2001:db8:bad::/48")
	if err := other.Apply(ctx, rs2); err != nil {
		t.Fatal(err)
	}
	k.reads = 0
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeElements || st.Planned != PlannedKernel || k.reads == 0 ||
		!reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4", "list_bad_v6"}) {
		t.Fatalf("after foreign write: stats %+v, %d set reads", st, k.reads)
	}
	checkInEffect(t, a, rs)

	// A failed apply forgets the state.
	k.failFlush = errors.New("EINVAL")
	bad := sampleRuleset()
	bad.Sets[2].Elements = pfx("198.51.101.0/24")
	if err := a.Apply(ctx, bad); err == nil {
		t.Fatal("apply succeeded")
	}
	k.failFlush = nil
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop || st.Planned != PlannedKernel {
		t.Fatalf("after failure: stats %+v", st)
	}
}

// Edits inside the table that leave the marker alone are not seen by the
// memory plan (by design: the drift check finds them); after ForgetState
// the kernel plan repairs them.
func TestElementSyncMemoryTrustsMarker(t *testing.T) {
	k, a := appliedFake(t, Options{})
	ctx := context.Background()
	// Someone empties list_bad_v4 behind our back.
	k.tables["nfsync"].sets[2].elems = nil
	k.tables["nfsync"].sets[2].deadlines = nil
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop || st.Planned != PlannedMemory {
		t.Fatalf("stats %+v", st)
	}
	a.ForgetState()
	if err := a.Apply(ctx, sampleRuleset()); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeElements || st.Planned != PlannedKernel ||
		!reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4"}) {
		t.Fatalf("after ForgetState: stats %+v", st)
	}
	checkInEffect(t, a, sampleRuleset())
}

// manyV4 returns n non-adjacent /32s starting at base.
func manyV4(base [4]byte, n int) []netip.Prefix {
	out := make([]netip.Prefix, n)
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	for i := range n {
		x := v + uint32(i)*2
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)}), 32)
	}
	return out
}

func TestElementSyncFallsBackWhenMostElementsChange(t *testing.T) {
	big := func(listA, listB []netip.Prefix) *ir.Ruleset {
		rs := sampleRuleset()
		rs.Sets[2].Elements, rs.Sets[2].Size = listA, 1<<14
		rs.Sets[3].Elements, rs.Sets[3].Size = nil, 1024
		rs.Sets[0].Elements, rs.Sets[0].Size = listB, 1<<14
		return rs
	}
	a1, a2 := manyV4([4]byte{100, 64, 0, 0}, 3000), manyV4([4]byte{100, 65, 0, 0}, 3000)
	b := manyV4([4]byte{11, 0, 0, 0}, 2000)
	cases := []struct {
		name   string
		pct    int
		next   *ir.Ruleset
		mode   string
		reason string
	}{
		// list_bad_v4 holds 3000 of 5001 elements: replacing all of them is
		// a delta of 3000 deletes + 3000 adds, 119.98%.
		{name: "120% threshold 50", pct: 50, next: big(a2, b), mode: ModeFull, reason: "most elements changed (119%: the update writes 6000 of 5001 elements; threshold 50%)"},
		{name: "120% threshold 99", pct: 99, next: big(a2, b), mode: ModeFull, reason: "most elements changed (119%"},
		{name: "120% threshold 100", pct: 100, next: big(a2, b), mode: ModeElements},
		{name: "120% default (off)", next: big(a2, b), mode: ModeElements},
		// safe_ssh_v4 holds 2000 of 5001: replacing them is 79.98%.
		{name: "80% threshold 80", pct: 80, next: big(a1, manyV4([4]byte{12, 0, 0, 0}, 2000)), mode: ModeElements},
		{name: "80% threshold 79", pct: 79, next: big(a1, manyV4([4]byte{12, 0, 0, 0}, 2000)), mode: ModeFull, reason: "most elements changed (79%"},
		// One element changed in the big set: a delta of two intervals
		// (decision D17), far below any threshold.
		{name: "one element", pct: 1, next: big(append(slices.Clone(a1[1:]), netip.MustParsePrefix("100.66.0.1/32")), b), mode: ModeElements},
		// At or below the floor: never.
		{name: "small ruleset", pct: 50, next: func() *ir.Ruleset {
			rs := sampleRuleset()
			rs.Sets[2].Elements = pfx("198.51.100.0/24")
			return rs
		}(), mode: ModeElements},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newFakeKernel()
			a := mustNew(t, Options{Dial: k.dial, ElementSyncMaxChangePercent: tc.pct})
			start := big(a1, b)
			if tc.name == "small ruleset" {
				start = sampleRuleset()
			}
			if err := a.Apply(context.Background(), start); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(context.Background(), tc.next); err != nil {
				t.Fatal(err)
			}
			st := a.LastApplyStats()
			if st.Mode != tc.mode || !strings.HasPrefix(st.Reason, tc.reason) {
				t.Fatalf("mode %q reason %q, want %q %q", st.Mode, st.Reason, tc.mode, tc.reason)
			}
			if st.Planned != PlannedMemory {
				t.Fatalf("planned %q", st.Planned)
			}
			checkInEffect(t, a, tc.next)
		})
	}
}

// timedRuleset is sampleRuleset with expiring elements in list_bad_v4.
func timedRuleset(t0 time.Time) *ir.Ruleset {
	rs := sampleRuleset()
	rs.Sets[2].Elements = pfx("0.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24", "255.255.255.255/32")
	rs.Sets[2].Expires = map[netip.Prefix]time.Time{
		netip.MustParsePrefix("198.51.100.0/24"): t0.Add(time.Hour),
		netip.MustParsePrefix("203.0.113.0/24"):  t0.Add(2 * time.Hour),
	}
	return rs
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time                       { return c.t }
func (c *fakeClock) add(d time.Duration)                  { c.t = c.t.Add(d) }
func unexpired(rs *ir.Ruleset, now time.Time) *ir.Ruleset { return ir.Unexpired(rs, now) }

func TestCompileElementTimeouts(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	rs := timedRuleset(t0)
	p, err := compile(rs, "g", t0.Add(-1500*time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	sp := p.sets[2]
	if !sp.set.HasTimeout || sp.set.Timeout != 0 || p.sets[0].set.HasTimeout {
		t.Fatalf("set flags: %+v / %+v", sp.set, p.sets[0].set)
	}
	var got []string
	for _, e := range sp.elements() {
		got = append(got, fmt.Sprintf("%v end=%v timeout=%v", netip.AddrFrom4([4]byte(e.Key)), e.IntervalEnd, e.Timeout))
	}
	want := []string{
		"0.0.0.0 end=false timeout=0s",
		"1.0.0.0 end=true timeout=0s",
		"198.51.100.0 end=false timeout=1h0m0.002s", // rounded up to whole ms
		"198.51.101.0 end=true timeout=0s",
		"203.0.113.0 end=false timeout=2h0m0.002s",
		"203.0.114.0 end=true timeout=0s",
		"255.255.255.255 end=false timeout=0s",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("elements:\n%s", strings.Join(got, "\n"))
	}
	if d := elementTimeout(100 * time.Microsecond); d != time.Millisecond {
		t.Fatalf("elementTimeout rounds %v", d)
	}
}

func TestApplyElementTimeouts(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: t0}
	k := newFakeKernel()
	k.clock = clk.now
	a := mustNew(t, Options{Dial: k.dial, Now: clk.now})
	rs := timedRuleset(t0)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(k.calls, "add set nfsync list_bad_v4 id=3 anon=false interval=true timeout=true n=0") {
		t.Fatalf("no timeout set in %q", k.calls)
	}
	checkInEffect(t, a, rs)

	// Re-applying the same ruleset later is a noop, planned from memory and
	// from the kernel (whose expiries are approximate).
	for _, forget := range []bool{false, true} {
		clk.add(10 * time.Second)
		if forget {
			a.ForgetState()
		}
		k.calls = nil
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if st := a.LastApplyStats(); st.Mode != ModeNoop || len(k.calls) != 0 {
			t.Fatalf("forget=%v: stats %+v calls %q", forget, st, k.calls)
		}
	}
	// Even when the kernel's view of the time left is off by a second.
	k.clock = func() time.Time { return clk.now().Add(time.Second) }
	a.ForgetState()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop {
		t.Fatalf("skewed kernel: stats %+v", st)
	}
	k.clock = clk.now

	// An expiry change rewrites the set (both planning sources): the
	// interval would be deleted and re-added, so the set is rebuilt (D22).
	for i, forget := range []bool{false, true} {
		rs2 := timedRuleset(t0)
		rs2.Sets[2].Expires[netip.MustParsePrefix("198.51.100.0/24")] = t0.Add(time.Hour + time.Duration(i+5)*time.Minute)
		if forget {
			a.ForgetState()
		}
		if err := a.Apply(ctx, rs2); err != nil {
			t.Fatal(err)
		}
		if st := a.LastApplyStats(); st.Mode != ModeFull || !reflect.DeepEqual(st.RebuiltSets, []string{"list_bad_v4"}) ||
			!reflect.DeepEqual(st.ChangedSets, []string{"list_bad_v4"}) {
			t.Fatalf("forget=%v: expiry change: stats %+v", forget, st)
		}
		rs = rs2
	}

	// The first element expires in the kernel. Applying the same input
	// drops it (ir.Unexpired): a new generation, the set itself unchanged,
	// so only the marker is rewritten.
	clk.t = t0.Add(time.Hour + 30*time.Minute)
	for _, forget := range []bool{false, true} {
		if forget {
			a.ForgetState()
		}
		k.calls = nil
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		st := a.LastApplyStats()
		wantMode := ModeElements
		if forget {
			wantMode = ModeNoop // marker already rewritten by the first round
		}
		if st.Mode != wantMode || st.SetsChanged != 0 {
			t.Fatalf("forget=%v: after expiry: stats %+v calls %q", forget, st, k.calls)
		}
		checkInEffect(t, a, unexpired(rs, clk.now()))
	}
	if g, _ := a.Generation(ctx); g != Fingerprint(unexpired(rs, clk.now())) {
		t.Fatal("marker is not the fingerprint of the unexpired ruleset")
	}

	// The last expiring element expires: the set loses the timeout flag,
	// a structural change.
	clk.t = t0.Add(3 * time.Hour)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeFull || !strings.Contains(st.Reason, `set "list_bad_v4": timeout flag differs (kernel true, desired false)`) {
		t.Fatalf("last expiry: stats %+v", st)
	}
	checkInEffect(t, a, unexpired(rs, clk.now()))
}

func TestApplyWithoutKernelTimeoutSupport(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	k := newFakeKernel()
	k.rejectTimeouts = true
	a := mustNew(t, Options{Dial: k.dial, Now: func() time.Time { return t0 }})
	rs := timedRuleset(t0)
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	st := a.LastApplyStats()
	if st.Mode != ModeFull || !strings.Contains(st.Reason, "kernel does not support per-element timeouts") {
		t.Fatalf("stats %+v", st)
	}
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := Normalize(rs); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current %+v", cur)
	}
	// From now on, no timeouts are attempted: the next apply is a noop.
	k.calls = nil
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	if st := a.LastApplyStats(); st.Mode != ModeNoop {
		t.Fatalf("second apply: %+v", st)
	}

	// Other errors are not retried without timeouts.
	k2 := newFakeKernel()
	k2.failFlush = fmt.Errorf("conn.Receive: %w", unix.ENOMEM)
	a2 := mustNew(t, Options{Dial: k2.dial, Now: func() time.Time { return t0 }})
	if err := a2.Apply(ctx, rs); !errors.Is(err, unix.ENOMEM) {
		t.Fatalf("err %v", err)
	}
	// One attempt: the first transaction (creating the sets) fails, and
	// nothing is retried.
	if n := strings.Count(strings.Join(k2.calls, "\n"), "add set nfsync list_bad_v4 "); n != 1 {
		t.Fatalf("calls %q", k2.calls)
	}
}

// Elements past their expiry are never written (a zero timeout would make
// them permanent), and the read-back skips elements the kernel has not
// garbage-collected yet.
func TestExpiredElementsNotWritten(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial, Now: func() time.Time { return t0.Add(time.Hour) }})
	rs := timedRuleset(t0) // 198.51.100.0/24 expires exactly at t0+1h
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := setByName(t, cur, "list_bad_v4").Elements; !reflect.DeepEqual(got, pfx("0.0.0.0/8", "203.0.113.0/24", "255.255.255.255/32")) {
		t.Fatalf("elements %v", got)
	}

	// Decode: an interval with a timeout and nothing left is skipped.
	elems := []nft.SetElement{
		{Key: []byte{0, 0, 0, 0}, IntervalEnd: true},
		{Key: []byte{10, 0, 0, 0}, Timeout: time.Hour, Expires: 0},
		{Key: []byte{10, 0, 1, 0}, IntervalEnd: true},
		{Key: []byte{10, 0, 2, 0}, Timeout: time.Hour, Expires: time.Minute},
		{Key: []byte{10, 0, 3, 0}, IntervalEnd: true},
		{Key: []byte{10, 0, 4, 0}},
		{Key: []byte{10, 0, 5, 0}, IntervalEnd: true},
	}
	ps, left, err := elementsToPrefixes(elems, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ps, pfx("10.0.2.0/24", "10.0.4.0/24")) ||
		!reflect.DeepEqual(left, map[netip.Prefix]time.Duration{netip.MustParsePrefix("10.0.2.0/24"): time.Minute}) {
		t.Fatalf("decoded %v %v", ps, left)
	}
}

func setByName(t *testing.T, rs *ir.Ruleset, name string) ir.Set {
	t.Helper()
	for _, s := range rs.Sets {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no set %q", name)
	return ir.Set{}
}
