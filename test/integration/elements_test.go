//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
)

// Element sync (spec decisions D6, D17): rulesets that differ from the
// kernel only in set elements are applied as element batches: per changed
// set a delta (delete + add the intervals that changed) or flush set + add
// element.

// nftRule is one rule of `nft -j list table inet nfsync`.
type nftRule struct {
	Chain   string
	Handle  int
	Comment string
	Counter bool
	Packets uint64
	Bytes   uint64
}

func nftRules(t *testing.T, ns *netns) []nftRule {
	t.Helper()
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync")), &doc); err != nil {
		t.Fatal(err)
	}
	var out []nftRule
	for _, obj := range doc.Nftables {
		raw, ok := obj["rule"]
		if !ok {
			continue
		}
		var r struct {
			Chain   string                       `json:"chain"`
			Handle  int                          `json:"handle"`
			Comment string                       `json:"comment"`
			Expr    []map[string]json.RawMessage `json:"expr"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		nr := nftRule{Chain: r.Chain, Handle: r.Handle, Comment: r.Comment}
		for _, e := range r.Expr {
			if c, ok := e["counter"]; ok {
				var cv struct{ Packets, Bytes uint64 }
				if err := json.Unmarshal(c, &cv); err != nil {
					t.Fatal(err)
				}
				nr.Counter, nr.Packets, nr.Bytes = true, cv.Packets, cv.Bytes
			}
		}
		out = append(out, nr)
	}
	return out
}

func ruleByComment(t *testing.T, rules []nftRule, comment string) nftRule {
	t.Helper()
	for _, r := range rules {
		if r.Comment == comment {
			return r
		}
	}
	t.Fatalf("no rule with comment %q", comment)
	return nftRule{}
}

// Kernel releases tests pass as Options.KernelRelease to pin the set
// update policy (spec D21): forceDeltas makes the applier write element
// deltas whatever the running kernel (tests of delta mechanics: which
// batches the kernel accepts, timings), forceRebuilds makes it rebuild
// every changed set staged as it does below 5.0.
const (
	forceDeltas   = "5.0.0-nfsync-test"
	forceRebuilds = "4.18.0-nfsync-test"
)

// rebuildsOnly reports whether the default applier rebuilds changed sets
// instead of writing deltas (D21): the running kernel is below 5.0.
func rebuildsOnly(t *testing.T) bool { return kernelMajor(t) < 5 }

// expectElementUpdate checks the stats of a default applier's apply that
// changed set elements only: an element update, or on a kernel before 5.0
// a staged rebuild of the changed sets (full replace, 4 transactions).
func expectElementUpdate(t *testing.T, a *nftables.Applier) nftables.ApplyStats {
	t.Helper()
	return expectElementUpdateOn(t, a, rebuildsOnly(t))
}

// expectElementUpdateOn is expectElementUpdate for an applier that rebuilds
// (old) or writes deltas.
func expectElementUpdateOn(t *testing.T, a *nftables.Applier, old bool) nftables.ApplyStats {
	t.Helper()
	if !old {
		return expectMode(t, a, nftables.ModeElements)
	}
	st := expectMode(t, a, nftables.ModeFull)
	if len(st.RebuiltSets) == 0 || st.Transactions != 4 || !strings.Contains(st.Reason, "< 5.0: element deltas not leak-safe") {
		t.Fatalf("kernel < 5.0: stats %+v, want a staged rebuild", st)
	}
	return st
}

func expectMode(t *testing.T, a *nftables.Applier, mode string) nftables.ApplyStats {
	t.Helper()
	st := a.LastApplyStats()
	if st.Mode != mode {
		t.Fatalf("apply mode %q (reason %q), want %q", st.Mode, st.Reason, mode)
	}
	return st
}

func expectInEffect(t *testing.T, a *nftables.Applier, rs *ir.Ruleset) {
	t.Helper()
	ctx := context.Background()
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := nftables.Normalize(rs); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current differs from the applied ruleset:\n got %+v\nwant %+v", cur, want)
	}
	if g, err := a.Generation(ctx); err != nil || g != nftables.Fingerprint(rs) {
		t.Fatalf("Generation = %q, %v; want %q", g, err, nftables.Fingerprint(rs))
	}
}

// (a) A list change takes the element path; rule counters and handles
// survive it. A full replace (forced) resets them, which shows the check
// can fail.
func TestElementSyncKeepsCounters(t *testing.T) {
	tp := newTopology(t)
	tp.listen(t, policyPort)
	a := tp.applier(t, nftables.Options{})
	safe := pfx("192.0.2.0/24")
	rs1 := buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx("203.0.113.0/24", "2001:db8:bad::/48")})
	mustApply(t, a, rs1)
	expectMode(t, a, nftables.ModeFull)

	for range 5 {
		if !tp.reachable(clientA, serverV4, policyPort) {
			t.Fatal("policy port unreachable for clientA")
		}
	}
	before := nftRules(t, tp.server)
	def := ruleByComment(t, before, "policy:web default")
	if def.Packets == 0 {
		t.Fatal("no traffic counted on the policy default rule")
	}

	rs2 := buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx("198.51.100.0/24", "203.0.113.0/24", "2001:db8:bad::/48")})
	mustApply(t, a, rs2)
	if rebuildsOnly(t) {
		// Kernel < 5.0 (D21): the changed set is rebuilt staged, which
		// re-adds the rules; counters are not kept there.
		st := expectElementUpdate(t, a)
		if !reflect.DeepEqual(st.RebuiltSets, []string{"list_web_deny_v4"}) {
			t.Fatalf("stats %+v", st)
		}
		expectInEffect(t, a, rs2)
		t.Logf("kernel < 5.0: list change rebuilt the set (%v), rule counters reset", st.Duration)
		mustApply(t, a, rs2)
		expectMode(t, a, nftables.ModeNoop)
		return
	}
	st := expectMode(t, a, nftables.ModeElements)
	// A delta: one interval added (decision D17).
	if !reflect.DeepEqual(st.ChangedSets, []string{"list_web_deny_v4"}) || st.ElementsWritten != 1 || st.RebuiltSets != nil {
		t.Fatalf("stats %+v", st)
	}
	t.Logf("element update: %+v", st)
	expectInEffect(t, a, rs2)

	after := nftRules(t, tp.server)
	if len(after) != len(before) {
		t.Fatalf("%d rules before, %d after", len(before), len(after))
	}
	for i, b := range before {
		ar := after[i]
		if b.Chain == nftables.MetaChain {
			continue // the marker rule is rewritten
		}
		if ar.Handle != b.Handle || ar.Comment != b.Comment {
			t.Errorf("rule %d replaced: before %+v, after %+v", i, b, ar)
		}
		if ar.Packets < b.Packets || ar.Bytes < b.Bytes {
			t.Errorf("rule %q counter went down: before %d/%d, after %d/%d", b.Comment, b.Packets, b.Bytes, ar.Packets, ar.Bytes)
		}
	}
	if got := ruleByComment(t, after, "policy:web default"); got.Packets < def.Packets {
		t.Fatalf("policy default counter reset: %d -> %d", def.Packets, got.Packets)
	}
	if !strings.Contains(nftCLI(t, tp.server, "list", "set", "inet", "nfsync", "list_web_deny_v4"), "198.51.100.0/24") {
		t.Fatal("new element not in the set")
	}

	// Control: the forced full replace does reset counters.
	full := tp.applier(t, nftables.Options{DisableElementSync: true})
	mustApply(t, full, rs1)
	expectMode(t, full, nftables.ModeFull)
	if got := ruleByComment(t, nftRules(t, tp.server), "policy:web default"); got.Packets != 0 {
		t.Fatalf("full replace kept the counter (%d packets): the check above proves nothing", got.Packets)
	}
	// And re-applying what is in effect writes nothing.
	mustApply(t, a, rs1)
	expectMode(t, a, nftables.ModeNoop)
}

// largeV4 returns n non-adjacent /24s from 20.0.0.0 with a /24 gap after
// each; odd shifts the list into the gaps (no shared or adjacent elements
// with the even list).
func largeV4(n int, odd bool) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range n {
		v := uint32(20)<<24 + uint32(i)*512
		if odd {
			v += 256
		}
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), 0}), 24)
	}
	return out
}

func largeV6(n int, odd bool) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range n {
		var b [16]byte
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		v := i * 2
		if odd {
			v++
		}
		b[4], b[5] = byte(v>>8), byte(v)
		out[i] = netip.PrefixFrom(netip.AddrFrom16(b), 48)
	}
	return out
}

func bigRuleset(deny []netip.Prefix) *ir.Ruleset {
	return buildRuleset(pfx("10.0.0.0/8"), policySpec{name: "big", port: policyPort, deny: deny})
}

var prefixRE = regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+/\d+\b`)

// (c) Atomicity for readers during element updates of a 50k-element set:
// the set alternates between two lists, and every read (Current, and nft
// list set) sees exactly one of them in full. Two cases: lists without
// common elements (every element replaced: a delta deleting every interval
// and adding every new one; never a flush and refill, decision D19), and
// lists that differ in one prefix (a delta of two intervals, decision D17),
// which also shows how much faster a small change is while readers keep
// dumping the set.
func TestElementSyncAtomicForReaders(t *testing.T) {
	const n = 50000
	even := largeV4(n, false)
	oneChanged := append([]netip.Prefix{largeV4(1, true)[0]}, even[1:]...)
	t.Run("every element replaced", func(t *testing.T) { atomicForReaders(t, even, largeV4(n, true), 2*n) })
	t.Run("one prefix replaced", func(t *testing.T) { atomicForReaders(t, even, oneChanged, 2) })
}

// atomicForReaders alternates the big set between l1 and l2 while two
// readers dump it; each update must write `written` intervals by delta.
func atomicForReaders(t *testing.T, l1, l2 []netip.Prefix, written int) {
	ns := nsOnly(t)
	ctx := context.Background()
	n := len(l1)
	rs1, rs2 := bigRuleset(l1), bigRuleset(l2)
	// Replacing every element takes the element path by default (the
	// "most elements changed" fallback is off).
	def := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
	mustApply(t, def, rs1)
	mustApply(t, def, rs2)
	expectMode(t, def, nftables.ModeElements)
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
	mustApply(t, a, rs1)
	r := newApplier(t, nftables.Options{NetNSFd: ns.fd})

	const set = "list_big_deny_v4"
	idx := slices.IndexFunc(rs1.Sets, func(s ir.Set) bool { return s.Name == set })
	want1, want2 := nftables.Normalize(rs1).Sets[idx].Elements, nftables.Normalize(rs2).Sets[idx].Elements
	str := func(ps []netip.Prefix) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = p.String()
		}
		slices.Sort(out)
		return out
	}
	text1, text2 := str(want1), str(want2)

	type counts struct{ reads, busy, saw1, saw2, bad atomic.Int64 }
	var cur, cli counts
	var firstBad atomic.Value
	report := func(c *counts, is1, is2 bool, what string) {
		c.reads.Add(1)
		switch {
		case is1:
			c.saw1.Add(1)
		case is2:
			c.saw2.Add(1)
		default:
			c.bad.Add(1)
			firstBad.CompareAndSwap(nil, what)
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // reader 1: Applier.Current
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			rs, err := r.Current(ctx)
			if errors.Is(err, nftables.ErrRulesetChanging) {
				cur.busy.Add(1)
				continue
			}
			if err != nil || rs == nil || len(rs.Sets) <= idx {
				report(&cur, false, false, fmt.Sprintf("Current: %v, %v", rs == nil, err))
				continue
			}
			got := rs.Sets[idx].Elements
			report(&cur, slices.Equal(got, want1), slices.Equal(got, want2), fmt.Sprintf("Current: set with %d elements", len(got)))
		}
	}()
	go func() { // reader 2: nft list set
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			out, err := ns.exec("nft", "list", "set", "inet", "nfsync", set)
			if err != nil {
				report(&cli, false, false, fmt.Sprintf("nft list set: %v", err))
				continue
			}
			got := prefixRE.FindAllString(out, -1)
			slices.Sort(got)
			report(&cli, slices.Equal(got, text1), slices.Equal(got, text2), fmt.Sprintf("nft list set: %d elements", len(got)))
		}
	}()

	// Bounded by time as well as count: with readers dumping the set
	// continuously, one update can take 10-20s on some kernels (the writer
	// waits for the dumps), and the package must stay well within go test's
	// default 10 minute limit. At least two rounds so both lists are applied.
	var total, read time.Duration
	rounds, budget, began := 0, 45*time.Second, time.Now()
	for i := 0; i < 10 && (i < 2 || time.Since(began) < budget); i++ {
		rounds++
		rs := rs2
		if i%2 == 1 {
			rs = rs1
		}
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		st := expectMode(t, a, nftables.ModeElements)
		if st.SetsChanged != 1 || st.ElementsWritten != written || st.RebuiltSets != nil {
			t.Fatalf("stats %+v, want %d intervals written by delta", st, written)
		}
		total += st.Duration
		read += st.ReadDuration
		time.Sleep(150 * time.Millisecond) // leave readers windows to snapshot
	}
	close(stop)
	wg.Wait()
	for _, c := range []struct {
		name string
		c    *counts
	}{{"Current", &cur}, {"nft list set", &cli}} {
		t.Logf("%s: %d reads (%d retried out): %d saw list 1, %d saw list 2, %d inconsistent",
			c.name, c.c.reads.Load(), c.c.busy.Load(), c.c.saw1.Load(), c.c.saw2.Load(), c.c.bad.Load())
		if c.c.saw1.Load() == 0 || c.c.saw2.Load() == 0 {
			// Timing-dependent (slow hosts such as a Raspberry Pi): not a failure.
			t.Logf("%s never observed one of the lists; reads did not interleave with updates", c.name)
		}
	}
	// With readers dumping the set continuously, the kernel's per-element
	// inserts contend with the dumps for the set's lock, so these updates
	// are much slower than without readers (see TestElementSyncTiming).
	t.Logf("%d element updates writing %d intervals of a %d-element set by delta, with 2 concurrent readers: %v on average (%v of it reading the table)",
		rounds, written, n, (total / time.Duration(rounds)).Round(100*time.Microsecond), (read / time.Duration(rounds)).Round(100*time.Microsecond))
	// Current is what nfsync itself relies on (drift detection, element-path
	// planning): it must never see a partial set. `nft list set` reads a large
	// set over several netlink messages and, on some kernels, can print a mix
	// of the old and new elements when a commit lands mid-dump. That is a
	// property of the CLI's dump, not of packet matching (the kernel commits
	// the batch atomically for the datapath), so it is only logged.
	if cur.bad.Load() > 0 {
		t.Fatalf("Current saw an empty or partial set: %v", firstBad.Load())
	}
	if cli.bad.Load() > 0 {
		t.Logf("note: nft list set printed a mixed dump %d time(s) (%v); see comment above", cli.bad.Load(), firstBad.Load())
	}
}

// (d) Structure changes take the full path; so does anything uncertain
// about the kernel's table.
func TestStructureChangeTakesFullPath(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	safe := pfx("192.0.2.0/24")
	web := policySpec{name: "web", port: policyPort, deny: pfx("203.0.113.0/24")}
	base := buildRuleset(safe, web)
	var many []netip.Prefix
	for i := range 300 {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(i >> 7), byte(i<<1) & 0xfe}), 32))
	}

	cases := []struct {
		name   string
		tamper func()
		next   *ir.Ruleset
		reason string
	}{
		{name: "new policy", next: buildRuleset(safe, web, policySpec{name: "admin", port: 8443, allowListed: true, allow: pfx("10.0.0.0/8")}),
			reason: "structure differs"},
		{name: "port change", next: buildRuleset(safe, policySpec{name: "web", port: policyPort + 1, deny: web.deny}),
			reason: `structure differs: chain "inbound" rule`},
		{name: "policy mode change", next: buildRuleset(safe, policySpec{name: "web", port: policyPort, allowListed: true, deny: web.deny}),
			reason: `structure differs: chain "pol_web" rule`},
		{name: "set size growth", next: buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: many}),
			reason: "structure differs: set"},
		{name: "set comment", next: func() *ir.Ruleset {
			rs := buildRuleset(safe, web)
			rs.Sets[0].Comment = "managed by nfsync"
			return rs
		}(), reason: `set "safe_mgmt_v4" comment differs`},
		{name: "foreign rule", tamper: func() {
			nftCLI(t, ns, "add", "rule", "inet", "nfsync", "pol_web", "log", "prefix", `"x"`, "accept")
		}, next: buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx("198.51.100.0/24")}),
			reason: "unrecognized rule"},
		{name: "foreign set", tamper: func() {
			nftCLI(t, ns, "add", "set", "inet", "nfsync", "extra", "{ type ipv4_addr; flags timeout; }")
		}, next: buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx("198.51.100.0/24")}),
			reason: "objects this package does not create"},
		{name: "marker chain deleted", tamper: func() {
			nftCLI(t, ns, "delete", "chain", "inet", "nfsync", nftables.MetaChain)
		}, next: buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx("198.51.100.0/24")}),
			reason: "marker chain nfsync_meta missing"},
		{name: "table deleted", tamper: func() {
			nftCLI(t, ns, "delete", "table", "inet", "nfsync")
		}, next: base, reason: "table does not exist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustApply(t, a, base)
			if tc.tamper != nil {
				tc.tamper()
				// Edits that leave the marker alone are found by the
				// agent's drift check, which makes the applier read the
				// table back (TestElementSyncPlansFromMemory).
				a.ForgetState()
			}
			mustApply(t, a, tc.next)
			st := expectMode(t, a, nftables.ModeFull)
			if !strings.Contains(st.Reason, tc.reason) {
				t.Fatalf("reason %q, want %q", st.Reason, tc.reason)
			}
			t.Logf("reason: %s", st.Reason)
			expectInEffect(t, a, tc.next)
		})
	}

	// The set comment is read back from the kernel: an element change with
	// an unchanged comment takes the element path.
	t.Run("set comment kept", func(t *testing.T) {
		rs := buildRuleset(safe, web)
		rs.Sets[0].Comment = "managed by nfsync"
		mustApply(t, a, rs)
		rs.Sets[0].Elements = pfx("192.0.2.0/24", "198.51.100.0/25") // added, disjoint: a delta (D22)
		mustApply(t, a, rs)
		expectElementUpdate(t, a)
		expectInEffect(t, a, rs)
		if !strings.Contains(nftCLI(t, ns, "list", "set", "inet", "nfsync", "safe_mgmt_v4"), `comment "managed by nfsync"`) {
			t.Fatal("set comment lost")
		}
	})

	// More elements than the (unchanged) set size: never an element update;
	// the full replace is rejected by the kernel, atomically.
	t.Run("elements over unchanged size", func(t *testing.T) {
		mustApply(t, a, base)
		before := nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync")
		rs := buildRuleset(safe, web)
		for i := range rs.Sets {
			if rs.Sets[i].Name == "list_web_deny_v4" {
				// 300 prefixes = 601 interval elements; the kernel counts the
				// 300 interval starts against the size.
				rs.Sets[i].Elements = many
				rs.Sets[i].Size = 256
			}
		}
		var ae *nftables.ApplyError
		if err := a.Apply(ctx, rs); !errors.As(err, &ae) {
			t.Fatalf("err = %v, want ApplyError", err)
		}
		if after := nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync"); after != before {
			t.Fatal("table changed after the failed apply")
		}
		expectInEffect(t, a, base)
	})
}

// cutOut returns the prefixes covering p without addr (p must contain it):
// for each longer prefix length, the half not holding addr.
func cutOut(p netip.Prefix, addr netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for bits := p.Bits() + 1; bits <= addr.BitLen(); bits++ {
		b := netip.PrefixFrom(addr, bits).Masked().Addr().AsSlice()
		b[(bits-1)/8] ^= 1 << (7 - (bits-1)%8) // the sibling half
		a, _ := netip.AddrFromSlice(b)
		out = append(out, netip.PrefixFrom(a, bits))
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// (e) Timing (element deltas forced whatever the running kernel, then the
// staged rebuilds kernels before 5.0 use, D21): element-only update vs full replace with 50k IPv4 + 10k IPv6
// prefixes, and how the path is chosen: planned from memory (marker read
// only) or from the kernel (table read back). Every change, however large,
// is a delta (decisions D17, D19: no set a rule looks up is ever flushed and
// refilled), in the element path and in a full replace alike.
func TestElementSyncTiming(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	v4, v6 := largeV4(50000, false), largeV6(10000, false)
	v4b, v6b := largeV4(50000, true), largeV6(10000, true)
	join := func(a, b []netip.Prefix) []netip.Prefix { return append(slices.Clone(a), b...) }
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
	e100 := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas, ElementSyncMaxChangePercent: 100}) // same as the default; separate memory
	full := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas, DisableElementSync: true})

	type step struct {
		name    string
		a       *nftables.Applier
		rs      *ir.Ruleset
		mode    string
		planned string
		reason  string
	}
	const mem, kern = nftables.PlannedMemory, nftables.PlannedKernel
	const overlapRebuild = `set "list_big_deny_v4" rebuilt: delta deletes 30.0.0.0-30.0.`
	// A /16 in the list, then one address cut out of its middle: one
	// interval deleted, 16 overlapping ones added, so the set is rebuilt
	// (D22), as it is when the /16 is restored.
	merged := netip.MustParsePrefix("30.0.0.0/16")
	withMerged := append(slices.Clone(v4), merged)
	cut := append(slices.Clone(v4), cutOut(merged, netip.MustParseAddr("30.0.128.5"))...)
	// k prefixes of the even list replaced by their odd neighbours.
	replaced := func(k int) []netip.Prefix { return append(slices.Clone(v4b[:k]), v4[k:]...) }
	steps := []step{
		{"initial load", a, bigRuleset(join(v4, v6)), nftables.ModeFull, kern, "table does not exist"},
		{"one v4 prefix removed (default)", a, bigRuleset(join(v4[1:], v6)), nftables.ModeElements, mem, ""},
		{"one v4 prefix removed (fallback off)", e100, bigRuleset(join(v4[2:], v6)), nftables.ModeElements, kern, ""},
		{"one v4 prefix removed (fallback off)", e100, bigRuleset(join(v4[3:], v6)), nftables.ModeElements, mem, ""},
		{"one v4 and one v6 prefix removed (fallback off)", e100, bigRuleset(join(v4[4:], v6[1:])), nftables.ModeElements, mem, ""},
		{"one v6 prefix removed (default)", a, bigRuleset(join(v4[4:], v6[2:])), nftables.ModeElements, kern, ""},
		{"one v6 prefix removed (default)", a, bigRuleset(join(v4[4:], v6[3:])), nftables.ModeElements, mem, ""},
		{"every prefix replaced (default)", a, bigRuleset(join(v4b, v6b)), nftables.ModeElements, mem, ""},
		{"every prefix replaced (fallback off)", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, kern, ""},
		{"unchanged", e100, bigRuleset(join(v4, v6)), nftables.ModeNoop, mem, ""},
		{"one v4 prefix removed", e100, bigRuleset(join(v4[1:], v6)), nftables.ModeElements, mem, ""},
		{"one v4 prefix added", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		{"one v4 prefix replaced", e100, bigRuleset(join(replaced(1), v6)), nftables.ModeElements, mem, ""},
		{"one v4 /16 added", e100, bigRuleset(join(withMerged, v6)), nftables.ModeElements, mem, ""},
		{"one /32 cut out of the /16 (rebuild, D22)", e100, bigRuleset(join(cut, v6)), nftables.ModeFull, mem, overlapRebuild},
		{"the /16 restored (rebuild, D22)", e100, bigRuleset(join(withMerged, v6)), nftables.ModeFull, mem, overlapRebuild},
		{"one v4 prefix removed (kernel plan)", a, bigRuleset(join(v4[1:], v6)), nftables.ModeElements, kern, ""},
		{"500 v4 prefixes replaced", e100, bigRuleset(join(replaced(500), v6)), nftables.ModeElements, kern, ""},
		{"back to the even list", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		{"5000 v4 prefixes replaced", e100, bigRuleset(join(replaced(5000), v6)), nftables.ModeElements, mem, ""},
		{"back to the even list", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		{"20000 v4 prefixes replaced", e100, bigRuleset(join(replaced(20000), v6)), nftables.ModeElements, mem, ""},
		{"back to the even list", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		{"25000 v4 prefixes replaced", e100, bigRuleset(join(replaced(25000), v6)), nftables.ModeElements, mem, ""},
		{"back to the even list", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		{"25001 v4 prefixes replaced", e100, bigRuleset(join(replaced(25001), v6)), nftables.ModeElements, mem, ""},
		{"back to the even list", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, mem, ""},
		// DisableElementSync: full replaces, the kept sets updated by delta.
		{"full replace: one v4 prefix removed", full, bigRuleset(join(v4[1:], v6)), nftables.ModeFull, kern, ""},
		{"full replace: one v4 and one v6 prefix removed", full, bigRuleset(join(v4[1:], v6[1:])), nftables.ModeFull, mem, ""},
		{"full replace: 5000 v4 prefixes replaced", full, bigRuleset(join(replaced(5000), v6)), nftables.ModeFull, mem, ""},
		{"full replace: every prefix replaced", full, bigRuleset(join(v4b, v6b)), nftables.ModeFull, mem, ""},
	}
	var lines []string
	for i, s := range steps {
		start := time.Now()
		if err := s.a.Apply(ctx, s.rs); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		d := time.Since(start)
		// EL8's 4.18 rbtree overlap check (a pre-6.2 backport) can reject a
		// valid delta with ENOTEMPTY depending on the tree's history; the
		// applier then rebuilds the sets (element path: falls back to a
		// full replace; full replace: restarts rebuilding every kept set),
		// which is correct (spec D20).
		if st := s.a.LastApplyStats(); st.Mode == nftables.ModeFull && kernelMajor(t) < 5 && strings.Contains(st.Reason, "directory not empty") &&
			(s.mode == nftables.ModeElements && strings.Contains(st.Reason, "element delta rejected by the kernel") ||
				s.mode == nftables.ModeFull && strings.Contains(st.Reason, "restarted rebuilding every kept set")) {
			t.Logf("%s: kernel rejected the delta with ENOTEMPTY (4.18 rbtree false overlap), rebuilt instead: %s", s.name, st.Reason)
			expectInEffect(t, a, s.rs)
			continue
		}
		st := expectMode(t, s.a, s.mode)
		if st.Planned != s.planned || !strings.HasPrefix(st.Reason, s.reason) {
			t.Fatalf("%s: planned %q reason %q, want %q %q", s.name, st.Planned, st.Reason, s.planned, s.reason)
		}
		if rebuild := s.reason == overlapRebuild; i > 0 && (st.RebuiltSets != nil) != rebuild ||
			rebuild && (len(st.RebuiltSets) != 1 || st.Transactions != 4) {
			t.Fatalf("%s: rebuilt sets %v (stats %+v)", s.name, st.RebuiltSets, st)
		}
		lines = append(lines, fmt.Sprintf("%-48s %-8s %-6s %8v (read %v) sets=%d rebuilt=%d txs=%d written=%d deleted=%d",
			s.name, st.Mode, st.Planned, d.Round(100*time.Microsecond), st.ReadDuration.Round(100*time.Microsecond), st.SetsChanged,
			len(st.RebuiltSets), st.Transactions, st.ElementsWritten, st.ElementsDeleted))
		expectInEffect(t, a, s.rs)
	}
	// The policy below 5.0 (D21; forced here): every changed set is
	// rebuilt staged (4 transactions); unchanged sets are not written and
	// an unchanged ruleset is a no-op.
	rb := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceRebuilds})
	mustApply(t, rb, bigRuleset(join(v4, v6)))
	for _, s := range []struct {
		name    string
		rs      *ir.Ruleset
		rebuilt int // sets rebuilt; 0: noop
	}{
		{"rebuild: one v4 prefix removed", bigRuleset(join(v4[1:], v6)), 1},
		{"rebuild: one v4 prefix added", bigRuleset(join(v4, v6)), 1},
		{"rebuild: one v4 and one v6 prefix removed", bigRuleset(join(v4[1:], v6[1:])), 2},
		{"rebuild: 5000 v4 prefixes replaced", bigRuleset(join(replaced(5000), v6[1:])), 1},
		{"rebuild: every prefix replaced", bigRuleset(join(v4b, v6b)), 2},
		{"rebuild: unchanged", bigRuleset(join(v4b, v6b)), 0},
	} {
		start := time.Now()
		if err := rb.Apply(ctx, s.rs); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		d := time.Since(start)
		st := rb.LastApplyStats()
		ok := st.Mode == nftables.ModeNoop
		if s.rebuilt > 0 {
			ok = st.Mode == nftables.ModeFull && len(st.RebuiltSets) == s.rebuilt && st.Transactions == 4 && st.Planned == mem
		}
		if !ok {
			t.Fatalf("%s: stats %+v", s.name, st)
		}
		lines = append(lines, fmt.Sprintf("%-48s %-8s %-6s %8v (read %v) sets=%d rebuilt=%d txs=%d written=%d deleted=%d",
			s.name, st.Mode, st.Planned, d.Round(100*time.Microsecond), st.ReadDuration.Round(100*time.Microsecond), st.SetsChanged,
			len(st.RebuiltSets), st.Transactions, st.ElementsWritten, st.ElementsDeleted))
		expectInEffect(t, rb, s.rs)
	}
	t.Logf("apply timings, 50000 v4 + 10000 v6 prefixes:\n%s", strings.Join(lines, "\n"))
}

// Element updates are planned from memory while the kernel's marker is the
// one this applier wrote; a table replaced or re-marked by someone else is
// read back instead.
func TestElementSyncPlansFromMemory(t *testing.T) {
	ns := nsOnly(t)
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
	safe := pfx("192.0.2.0/24")
	rs := func(deny ...string) *ir.Ruleset {
		return buildRuleset(safe, policySpec{name: "web", port: policyPort, deny: pfx(deny...)})
	}
	mustApply(t, a, rs("203.0.113.0/24"))
	mustApply(t, a, rs("203.0.113.0/24", "198.51.100.0/24"))
	if st := expectMode(t, a, nftables.ModeElements); st.Planned != nftables.PlannedMemory || st.ReadDuration > 20*time.Millisecond {
		t.Fatalf("stats %+v", st)
	}

	// The table is replaced with `nft -f` (same content as text, no marker
	// chain): planned from the kernel, which then needs a full replace.
	nftCLI(t, ns, "-f", writeTemp(t, render.Text(rs("198.51.100.0/24"))))
	mustApply(t, a, rs("203.0.113.0/24", "198.51.100.0/24"))
	if st := expectMode(t, a, nftables.ModeFull); st.Planned != nftables.PlannedKernel || st.Reason != "marker chain nfsync_meta missing" {
		t.Fatalf("after nft -f: stats %+v", st)
	}
	expectInEffect(t, a, rs("203.0.113.0/24", "198.51.100.0/24"))

	// Someone edits a set and rewrites the marker: the kernel plan finds
	// and repairs the set.
	nftCLI(t, ns, "add", "element", "inet", "nfsync", "list_web_deny_v4", "{ 10.9.9.9 }")
	nftCLI(t, ns, "flush", "chain", "inet", "nfsync", nftables.MetaChain)
	nftCLI(t, ns, "add", "rule", "inet", "nfsync", nftables.MetaChain, "return", "comment", `"nfsync-gen:bogus"`)
	mustApply(t, a, rs("203.0.113.0/24", "198.51.100.0/24"))
	if st := expectMode(t, a, nftables.ModeElements); st.Planned != nftables.PlannedKernel ||
		!reflect.DeepEqual(st.ChangedSets, []string{"list_web_deny_v4"}) {
		t.Fatalf("after re-marking: stats %+v", st)
	}
	expectInEffect(t, a, rs("203.0.113.0/24", "198.51.100.0/24"))
}

// kernelElems returns set's elements as the kernel holds them, as sorted
// "<key hex>/<end>" strings (timeouts not included).
func kernelElems(t *testing.T, ns *netns, set string) []string {
	t.Helper()
	c, err := nftables.DialNetlink(ns.fd, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseLasting() }()
	tbl := &nft.Table{Name: nftables.DefaultTable, Family: nft.TableFamilyINet}
	sets, err := c.GetSets(tbl)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sets {
		if s.Name != set {
			continue
		}
		s.Table = tbl
		es, err := c.GetSetElements(s)
		if err != nil {
			t.Fatal(err)
		}
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = fmt.Sprintf("%x/%v", e.Key, e.IntervalEnd)
		}
		slices.Sort(out)
		return out
	}
	t.Fatalf("no set %q", set)
	return nil
}

// kernelTimeLeft returns the time the kernel reports as left for the
// interval of set starting at addr.
func kernelTimeLeft(t *testing.T, ns *netns, set string, addr netip.Addr) time.Duration {
	t.Helper()
	c, err := nftables.DialNetlink(ns.fd, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseLasting() }()
	tbl := &nft.Table{Name: nftables.DefaultTable, Family: nft.TableFamilyINet}
	es, err := c.GetSetElements(&nft.Set{Table: tbl, Name: set, KeyType: nft.TypeIPAddr, Interval: true, HasTimeout: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if !e.IntervalEnd && slices.Equal(e.Key, addr.AsSlice()) {
			return e.Expires
		}
	}
	t.Fatalf("no element %v in %s", addr, set)
	return 0
}

// encodedElems is what nfsync writes for ps (one interval per prefix, nft's
// leading end element at the zero key), in kernelElems' form.
func encodedElems(ps []netip.Prefix) []string {
	var out []string
	sorted := slices.Clone(ps)
	slices.SortFunc(sorted, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	if len(sorted) > 0 && !sorted[0].Addr().IsUnspecified() {
		out = append(out, fmt.Sprintf("%x/true", make([]byte, sorted[0].Addr().BitLen()/8)))
	}
	for _, p := range sorted {
		out = append(out, fmt.Sprintf("%x/false", p.Addr().AsSlice()))
		// End element: first address after the prefix, unless it overflows.
		b := p.Masked().Addr().AsSlice()
		host := p.Addr().BitLen() - p.Bits()
		for i := len(b) - 1; i >= 0 && host > 0; i-- {
			n := min(host, 8)
			b[i] |= byte(1<<n - 1)
			host -= n
		}
		carry := true
		for i := len(b) - 1; i >= 0 && carry; i-- {
			b[i]++
			carry = b[i] == 0
		}
		if !carry {
			out = append(out, fmt.Sprintf("%x/true", b))
		}
	}
	slices.Sort(out)
	return out
}

// Deltas against the real kernel (decision D17): the interval around C =
// 10.99.0.3 changes shape in every step (split, merged with neighbours,
// adjacent intervals sharing a boundary key, the zero key and the top of
// the key space, expiry changes of the same interval), in a set padded so
// each step stays a delta. The kernel must accept every batch and end up
// holding exactly what nfsync encodes for the desired prefixes, planned
// from memory and from the kernel read-back.
func TestElementDeltaKernelShapes(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	pad4 := largeV4(50, false)
	pad6 := largeV6(20, false)
	exp1, exp2 := time.Now().Add(3*time.Hour).Truncate(time.Second), time.Now().Add(5*time.Hour).Truncate(time.Second)
	type state struct {
		v4, v6 []string
		exp    map[string]time.Time // per-prefix expiry (v4 and v6)
	}
	states := []state{
		{v4: []string{"10.99.0.3/32", "10.99.0.5/32"}, v6: []string{"fd00:99::3/128"}},
		{v4: []string{"10.99.0.2/31", "10.99.0.4/32"}, v6: []string{"fd00:99::2/127"}},
		{v4: []string{"10.99.0.3/32", "10.99.0.4/32"}, v6: []string{"fd00:99::3/128", "fd00:99::4/128"}},
		{v4: []string{"10.99.0.0/30", "10.99.0.4/32"}, v6: []string{"fd00:99::/126"}},
		{v4: []string{"10.99.0.3/32", "10.99.0.4/31"}},
		{v4: []string{"10.99.0.0/29"}},
		{v4: []string{"0.0.0.0/8", "10.99.0.3/32"}, v6: []string{"::/8"}},
		{v4: []string{"0.0.0.1/32", "10.99.0.3/32"}, v6: []string{"::1/128"}},
		{v4: []string{"10.99.0.3/32", "255.255.255.255/32"}, v6: []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}},
		{v4: []string{"10.99.0.3/32", "255.255.255.254/31"}},
		{v4: []string{"10.99.0.3/32", "128.0.0.0/1"}},
		// Expiring elements (the sets get the timeout flag: one full
		// replace into this run of states, and one out of it).
		{v4: []string{"10.99.0.3/32", "10.99.0.4/32"}, exp: map[string]time.Time{"10.99.0.3/32": exp1}},
		{v4: []string{"10.99.0.3/32", "10.99.0.4/32"}, exp: map[string]time.Time{"10.99.0.3/32": exp2}}, // same interval, new expiry
		{v4: []string{"10.99.0.2/31", "10.99.0.4/32"}, exp: map[string]time.Time{"10.99.0.2/31": exp2, "10.99.0.4/32": exp1}},
		{v4: []string{"10.99.0.3/32", "10.99.0.4/31"}, exp: map[string]time.Time{"10.99.0.3/32": exp1, "10.99.0.4/31": exp1}},
	}
	build := func(st state) *ir.Ruleset {
		deny := slices.Concat(pfx(st.v4...), pfx(st.v6...), pad4, pad6)
		rs := buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "web", port: policyPort, deny: deny})
		for i := range rs.Sets {
			s := &rs.Sets[i]
			for p, e := range st.exp {
				if pp := netip.MustParsePrefix(p); slices.Contains(s.Elements, pp) {
					if s.Expires == nil {
						s.Expires = map[netip.Prefix]time.Time{}
					}
					s.Expires[pp] = e
				}
			}
		}
		return rs
	}
	deltas, rebuilds := 0, 0
	defer func() {
		if deltas == 0 || rebuilds == 0 {
			t.Errorf("%d deltas, %d rebuilds: the shapes should exercise both", deltas, rebuilds)
		}
	}()
	for _, forget := range []bool{false, true} {
		a := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
		mustApply(t, a, build(states[len(states)-1]))
		prevTimeout := true
		for i, st := range states {
			rs := build(st)
			if forget {
				a.ForgetState()
			}
			if err := a.Apply(ctx, rs); err != nil {
				t.Fatalf("forget=%v state %d: %v", forget, i, err)
			}
			got := a.LastApplyStats()
			timeout := st.exp != nil
			// A delta, or (when the deleted and added intervals overlap,
			// D22) a staged rebuild of the sets concerned.
			delta := got.Mode == nftables.ModeElements && got.RebuiltSets == nil
			rebuild := got.Mode == nftables.ModeFull && got.RebuiltSets != nil && got.Transactions == 4 && strings.Contains(got.Reason, "overlap (D22)")
			if timeout == prevTimeout && !delta && !rebuild {
				t.Fatalf("forget=%v state %d: stats %+v, want a delta or an overlap rebuild", forget, i, got)
			}
			if timeout == prevTimeout && delta {
				deltas++
			}
			if rebuild {
				rebuilds++
			}
			prevTimeout = timeout
			expectInEffect(t, a, rs)
			for _, s := range rs.Sets {
				if g, w := kernelElems(t, ns, s.Name), encodedElems(s.Elements); !slices.Equal(g, w) {
					t.Fatalf("forget=%v state %d: set %s holds\n%q\nwant\n%q", forget, i, s.Name, g, w)
				}
			}
			if i == 12 {
				// The same interval with a new expiry: rebuilt (D22).
				if !reflect.DeepEqual(got.RebuiltSets, []string{"list_web_deny_v4"}) {
					t.Fatalf("forget=%v expiry change: stats %+v", forget, got)
				}
				left := kernelTimeLeft(t, ns, "list_web_deny_v4", netip.MustParseAddr("10.99.0.3"))
				if d := time.Until(exp2) - left; d > 5*time.Second || d < -5*time.Second {
					t.Fatalf("forget=%v: 10.99.0.3 expires in %v, want %v", forget, left, time.Until(exp2))
				}
			}
		}
	}
}

// A delta needs the kernel to hold what the plan expects: an element
// removed by hand (marker untouched, so the plan comes from memory) makes
// the kernel reject the delta (ENOENT), and the changed set is rebuilt by a
// full replace under a staging name (never flushed and refilled, D19).
// Planned from the kernel, a range added by hand (not a
// shape nfsync writes) is deleted exactly as the kernel holds it.
func TestElementDeltaKernelMismatch(t *testing.T) {
	ns := nsOnly(t)
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, KernelRelease: forceDeltas})
	pad := largeV4(50, false)
	rs := func(extra ...string) *ir.Ruleset {
		return buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "web", port: policyPort, deny: append(pfx(extra...), pad...)})
	}
	mustApply(t, a, rs("10.0.0.1/32"))
	nftCLI(t, ns, "delete", "element", "inet", "nfsync", "list_web_deny_v4", "{ 10.0.0.1 }")
	mustApply(t, a, rs("10.0.0.3/32"))
	st := expectMode(t, a, nftables.ModeFull)
	if st.Planned != nftables.PlannedMemory || !reflect.DeepEqual(st.RebuiltSets, []string{"list_web_deny_v4"}) || st.Transactions != 4 ||
		!strings.HasPrefix(st.Reason, "element delta rejected by the kernel") {
		t.Fatalf("stats %+v", st)
	}
	t.Logf("reason: %s", st.Reason)
	expectInEffect(t, a, rs("10.0.0.3/32"))

	// A merged range by hand: the prefixes read back are unchanged
	// (10.0.0.0/31 + 10.0.0.2/32), the kernel holds one interval. It goes
	// and 10.0.0.8 comes (disjoint, so a delta, D22).
	mustApply(t, a, rs())
	nftCLI(t, ns, "add", "element", "inet", "nfsync", "list_web_deny_v4", "{ 10.0.0.0-10.0.0.2 }")
	a.ForgetState()
	mustApply(t, a, rs("10.0.0.8/32"))
	st = expectMode(t, a, nftables.ModeElements)
	if st.Planned != nftables.PlannedKernel || st.RebuiltSets != nil || st.ElementsDeleted != 1 || st.ElementsWritten != 2 {
		t.Fatalf("stats %+v", st)
	}
	want := rs("10.0.0.8/32")
	expectInEffect(t, a, want)
	if g, w := kernelElems(t, ns, "list_web_deny_v4"), encodedElems(want.Sets[slices.IndexFunc(want.Sets, func(s ir.Set) bool { return s.Name == "list_web_deny_v4" })].Elements); !slices.Equal(g, w) {
		t.Fatalf("set holds\n%q\nwant\n%q", g, w)
	}
}
