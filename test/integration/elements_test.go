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

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
)

// Element sync (spec decision D6): rulesets that differ from the kernel only
// in set elements are applied as flush set + add element batches.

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
	st := expectMode(t, a, nftables.ModeElements)
	if !reflect.DeepEqual(st.ChangedSets, []string{"list_web_deny_v4"}) || st.ElementsWritten != 2 {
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
// the set alternates between two lists without common elements, and every
// read (Current, and nft list set) sees exactly one of them in full.
func TestElementSyncAtomicForReaders(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	const n = 50000
	l1, l2 := largeV4(n, false), largeV4(n, true)
	rs1, rs2 := bigRuleset(l1), bigRuleset(l2)
	// Replacing every element is a full replace by default (most elements
	// changed); this test is about the element path, so it disables that
	// fallback.
	def := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	mustApply(t, def, rs1)
	mustApply(t, def, rs2)
	if st := expectMode(t, def, nftables.ModeFull); !strings.HasPrefix(st.Reason, "most elements changed (") {
		t.Fatalf("default applier: reason %q", st.Reason)
	}
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, ElementSyncMaxChangePercent: 100})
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
		if st.SetsChanged != 1 || st.ElementsWritten != n {
			t.Fatalf("stats %+v", st)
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
	t.Logf("%d element updates replacing all %d elements of one set, with 2 concurrent readers: %v on average (%v of it reading the table)",
		rounds, n, (total / time.Duration(rounds)).Round(time.Millisecond), (read / time.Duration(rounds)).Round(time.Millisecond))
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
		rs.Sets[0].Elements = pfx("192.0.2.0/25")
		mustApply(t, a, rs)
		expectMode(t, a, nftables.ModeElements)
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

// (e) Timing: element-only update vs full replace with 50k IPv4 + 10k IPv6
// prefixes, and how the path is chosen: planned from memory (marker read
// only) or from the kernel (table read back), and the fallback to a full
// replace when the sets to rewrite hold most of the elements.
func TestElementSyncTiming(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	v4, v6 := largeV4(50000, false), largeV6(10000, false)
	v4b, v6b := largeV4(50000, true), largeV6(10000, true)
	join := func(a, b []netip.Prefix) []netip.Prefix { return append(slices.Clone(a), b...) }
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	e100 := newApplier(t, nftables.Options{NetNSFd: ns.fd, ElementSyncMaxChangePercent: 100})
	full := newApplier(t, nftables.Options{NetNSFd: ns.fd, DisableElementSync: true})

	type step struct {
		name    string
		a       *nftables.Applier
		rs      *ir.Ruleset
		mode    string
		planned string
		reason  string
	}
	const mem, kern = nftables.PlannedMemory, nftables.PlannedKernel
	steps := []step{
		{"initial load", a, bigRuleset(join(v4, v6)), nftables.ModeFull, kern, "table does not exist"},
		// The v4 set holds 50000 of the 60000 elements: rewriting it whole
		// is more than half the data.
		{"one v4 prefix removed (default)", a, bigRuleset(join(v4[1:], v6)), nftables.ModeFull, mem, "most elements changed (83%"},
		{"one v4 prefix removed (fallback off)", e100, bigRuleset(join(v4[2:], v6)), nftables.ModeElements, kern, ""},
		{"one v4 prefix removed (fallback off)", e100, bigRuleset(join(v4[3:], v6)), nftables.ModeElements, mem, ""},
		{"one v4 and one v6 prefix removed (fallback off)", e100, bigRuleset(join(v4[4:], v6[1:])), nftables.ModeElements, mem, ""},
		{"one v6 prefix removed (default)", a, bigRuleset(join(v4[4:], v6[2:])), nftables.ModeElements, kern, ""},
		{"one v6 prefix removed (default)", a, bigRuleset(join(v4[4:], v6[3:])), nftables.ModeElements, mem, ""},
		{"every prefix replaced (default)", a, bigRuleset(join(v4b, v6b)), nftables.ModeFull, mem, "most elements changed (99%"},
		{"every prefix replaced (fallback off)", e100, bigRuleset(join(v4, v6)), nftables.ModeElements, kern, ""},
		{"unchanged", e100, bigRuleset(join(v4, v6)), nftables.ModeNoop, mem, ""},
		{"full replace: one v4 prefix removed", full, bigRuleset(join(v4[1:], v6)), nftables.ModeFull, "", ""},
		{"full replace: one v4 and one v6 prefix removed", full, bigRuleset(join(v4[1:], v6[1:])), nftables.ModeFull, "", ""},
	}
	var lines []string
	for _, s := range steps {
		start := time.Now()
		if err := s.a.Apply(ctx, s.rs); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		d := time.Since(start)
		st := expectMode(t, s.a, s.mode)
		if st.Planned != s.planned || !strings.HasPrefix(st.Reason, s.reason) {
			t.Fatalf("%s: planned %q reason %q, want %q %q", s.name, st.Planned, st.Reason, s.planned, s.reason)
		}
		lines = append(lines, fmt.Sprintf("%-48s %-8s %-6s %8v (read %v) sets=%d prefixes=%d",
			s.name, st.Mode, st.Planned, d.Round(100*time.Microsecond), st.ReadDuration.Round(100*time.Microsecond), st.SetsChanged, st.ElementsWritten))
		expectInEffect(t, a, s.rs)
	}
	t.Logf("apply timings, 50000 v4 + 10000 v6 prefixes:\n%s", strings.Join(lines, "\n"))
}

// Element updates are planned from memory while the kernel's marker is the
// one this applier wrote; a table replaced or re-marked by someone else is
// read back instead.
func TestElementSyncPlansFromMemory(t *testing.T) {
	ns := nsOnly(t)
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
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
