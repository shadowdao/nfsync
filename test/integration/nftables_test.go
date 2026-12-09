//go:build integration

package integration_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/testutil"
)

// nsOnly gives a test an empty server namespace (no traffic needed).
func nsOnly(t *testing.T) *netns {
	t.Helper()
	testutil.RequireNetAdmin(t)
	return newNetns(t, "server")
}

func sampleRuleset(denyB bool) *ir.Ruleset {
	deny := pfx("192.0.2.0/24", "255.255.255.255/32", "2001:db8:bad::/48")
	if denyB {
		deny = append(deny, host(clientB), host(clientB6))
	}
	return buildRuleset(pfx("10.99.0.0/24", "fd00:99::/64"),
		policySpec{name: "web", port: policyPort, deny: deny},
		policySpec{name: "admin", port: 8443, allowListed: true, allow: pfx("0.0.0.0/0", "::/0")},
	)
}

// (a) apply, read back, replace; another table is untouched.
func TestApplyReplaceOtherTableUntouched(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	other := `table inet other {
	set keep { type ipv4_addr; flags interval; elements = { 10.0.0.0/8 } }
	chain c { type filter hook input priority 0; policy accept; ip saddr @keep accept comment "other"; }
}
`
	cmd := exec.Command("nsenter", "-t", fmt.Sprint(ns.pid), "-n", "--", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(other)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("load other table: %v\n%s", err, out)
	}
	otherBefore := nftCLI(t, ns, "-j", "list", "table", "inet", "other")

	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, TextRenderer: render.Text})
	if cur, err := a.Current(ctx); err != nil || cur != nil {
		t.Fatalf("Current before apply = %v, %v", cur, err)
	}
	rs1 := sampleRuleset(false)
	mustApply(t, a, rs1) // Validate includes nft -c on render.Text here
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := nftables.Normalize(rs1); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current after apply:\n got %+v\nwant %+v", cur, want)
	}
	if g, err := a.Generation(ctx); err != nil || g != nftables.Fingerprint(rs1) {
		t.Fatalf("Generation = %q, %v", g, err)
	}
	js := nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync")
	for _, s := range []string{`"list_web_deny_v4"`, `"pol_web"`, `"policy:web deny"`, `"nfsync_meta"`} {
		if !strings.Contains(js, s) {
			t.Errorf("nft -j list lacks %s", s)
		}
	}
	listing := nftCLI(t, ns, "list", "table", "inet", "nfsync")
	t.Logf("nft list table inet nfsync:\n%s", listing)

	rs2 := sampleRuleset(true)
	mustApply(t, a, rs2)
	cur, err = a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := nftables.Normalize(rs2); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current after replace:\n got %+v\nwant %+v", cur, want)
	}
	if g, _ := a.Generation(ctx); g != nftables.Fingerprint(rs2) {
		t.Fatalf("generation not updated")
	}
	// Exactly one nfsync table, and the other table is byte-identical.
	if n := strings.Count(nftCLI(t, ns, "list", "tables"), "table inet nfsync"); n != 1 {
		t.Fatalf("%d nfsync tables", n)
	}
	if after := nftCLI(t, ns, "-j", "list", "table", "inet", "other"); after != otherBefore {
		t.Fatalf("table inet other changed:\nbefore %s\nafter  %s", otherBefore, after)
	}
}

// Validate's nft -c step catches what the kernel would reject.
func TestValidateNftCheck(t *testing.T) {
	ns := nsOnly(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, TextRenderer: render.Text})
	if err := a.Validate(context.Background(), sampleRuleset(false)); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// A text renderer whose output nft rejects (port out of range).
	bad := newApplier(t, nftables.Options{NetNSFd: ns.fd, TextRenderer: func(*ir.Ruleset) string {
		return "table inet nfsync { chain c { type filter hook prerouting priority -150; policy accept; tcp dport 99999 accept; } }\n"
	}})
	if err := bad.Validate(context.Background(), sampleRuleset(false)); err == nil || !strings.Contains(err.Error(), "nft -c") {
		t.Fatalf("want nft -c error, got %v", err)
	}
}

// D2: the netlink-applied table lists the same as the text emitter's.
func TestTextParity(t *testing.T) {
	ns := nsOnly(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	rs := sampleRuleset(true)
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	mustApply(t, a, rs)
	viaNetlink := stripCounters(nftCLI(t, ns, "list", "table", "inet", "nfsync"))

	text := render.Text(rs)
	// The marker chain is backend-specific; add it to the text for the
	// comparison.
	text = strings.Replace(text, "table inet nfsync {\n",
		"table inet nfsync {\n\tchain nfsync_meta {\n\t\treturn comment \"nfsync-gen:"+nftables.Fingerprint(rs)+"\"\n\t}\n", 1)
	cmd := exec.Command("nsenter", "-t", fmt.Sprint(ns.pid), "-n", "--", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v\n%s\n%s", err, out, text)
	}
	viaText := stripCounters(nftCLI(t, ns, "list", "table", "inet", "nfsync"))
	// Chain order differs (marker chain first in the text); compare per
	// object by sorting blocks.
	if canonBlocks(viaNetlink) != canonBlocks(viaText) {
		t.Fatalf("listings differ\n--- netlink:\n%s\n--- text:\n%s", viaNetlink, viaText)
	}
}

// canonBlocks splits an nft listing into its top-level objects and sorts
// them, so object order does not matter.
func canonBlocks(s string) string {
	var blocks []string
	var cur strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if l == "}" || strings.HasPrefix(l, "table ") {
			continue
		}
		if strings.HasPrefix(l, "\tset ") || strings.HasPrefix(l, "\tchain ") {
			if cur.Len() > 0 {
				blocks = append(blocks, strings.TrimSpace(cur.String()))
			}
			cur.Reset()
		}
		cur.WriteString(l + "\n")
	}
	blocks = append(blocks, strings.TrimSpace(cur.String()))
	sortStrings(blocks)
	return strings.Join(blocks, "\n\n")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// (b) an invalid ruleset that bypasses Validate fails in the kernel and
// leaves the previous ruleset fully intact.
func TestApplyAtomicOnKernelError(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	good := sampleRuleset(false)
	mustApply(t, a, good)
	before := nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync")

	// The errno each case must fail with. Kernels agree on these (4.18,
	// 6.1, 6.8, 6.12, 7.3); only newer ones add extended-ack offsets and
	// messages, so the error text is not compared.
	wantErrno := map[string]syscall.Errno{
		"jump to missing chain": syscall.ENOENT,
		"v6 element in v4 set":  syscall.EINVAL,
		"set over its size":     syscall.ENFILE,
		"jump loop":             syscall.EMLINK,
	}
	bad := map[string]func(rs *ir.Ruleset){
		"jump to missing chain": func(rs *ir.Ruleset) {
			rs.Chains[1].Rules = append(rs.Chains[1].Rules[:1], append([]ir.Rule{{Verdict: ir.Jump, Target: "pol_missing"}}, rs.Chains[1].Rules[1:]...)...)
		},
		"v6 element in v4 set": func(rs *ir.Ruleset) {
			rs.Sets[0].Elements = append(rs.Sets[0].Elements, pfx("2001:db8::/32")...)
		},
		"set over its size": func(rs *ir.Ruleset) {
			var many []netip.Prefix
			for i := 0; i < 600; i++ {
				many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}), 32))
			}
			rs.Sets[0].Elements, rs.Sets[0].Size = many, 16
		},
		"jump loop": func(rs *ir.Ruleset) {
			last := len(rs.Chains) - 1
			rs.Chains[last].Rules = append([]ir.Rule{{Verdict: ir.Jump, Target: "inbound"}}, rs.Chains[last].Rules...)
		},
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			rs := sampleRuleset(true) // differs from good, so a partial apply would show
			mutate(rs)
			if err := a.Validate(ctx, rs); err == nil {
				t.Errorf("Validate accepted it (test only needs Apply to fail, continuing)")
			}
			err := a.Apply(ctx, rs)
			if err == nil {
				t.Fatal("Apply succeeded")
			}
			t.Logf("Apply error: %v", err)
			var ae *nftables.ApplyError
			if !errors.As(err, &ae) {
				t.Errorf("Apply error is %T, want *nftables.ApplyError", err)
			}
			if !errors.Is(err, wantErrno[name]) {
				t.Errorf("Apply error does not carry %v (%s)", wantErrno[name], unix.ErrnoName(wantErrno[name]))
			}
			if after := nftCLI(t, ns, "-j", "list", "table", "inet", "nfsync"); after != before {
				t.Fatalf("table changed after failed apply:\nbefore %s\nafter  %s", before, after)
			}
			if g, err := a.Generation(ctx); err != nil || g != nftables.Fingerprint(good) {
				t.Fatalf("generation after failed apply: %q, %v", g, err)
			}
			if a.LastGeneration() != nftables.Fingerprint(good) {
				t.Fatalf("LastGeneration changed")
			}
		})
	}
}

// Atomicity of delete+add in one batch: a concurrent reader never sees the
// table missing or half-built while it is replaced over and over. (Reads
// spanning several dumps are made consistent with the ruleset generation
// ID; see Applier.Current.) The two rulesets differ only in set elements,
// so element sync is disabled to exercise the full replace;
// TestElementSyncAtomicForReaders covers the element path.
//
// A set rebuilt staged (D16: below 5.0 for every changed set, D21; on any
// kernel where a delta's deleted and added intervals overlap, D22) takes
// four commits, and a reader other than the writing Applier can see the
// intermediate ones (nfsync's own reads wait for its Apply). Those must
// still enforce exactly the old or the new policy: equal to one of the two
// rulesets once the set looked up under its staging name is renamed back
// and the unreferenced final-named copy is ignored.
func TestReplaceIsAtomicForReaders(t *testing.T) {
	t.Run("host kernel policy", func(t *testing.T) { testReplaceIsAtomicForReaders(t, "") })
	t.Run("forced staged rebuilds", func(t *testing.T) { testReplaceIsAtomicForReaders(t, forceRebuilds) })
}

// policyView is rs as the datapath sees it: sets no rule looks up dropped,
// a staged set (<name>__stage) under its final name.
func policyView(rs *ir.Ruleset) *ir.Ruleset {
	if rs == nil {
		return nil
	}
	const stage = "__stage"
	out := &ir.Ruleset{Table: rs.Table}
	used := map[string]bool{}
	for _, ch := range rs.Chains {
		c := ch
		c.Rules = slices.Clone(ch.Rules)
		for i := range c.Rules {
			used[c.Rules[i].Match.SrcSet] = true
			c.Rules[i].Match.SrcSet = strings.TrimSuffix(c.Rules[i].Match.SrcSet, stage)
		}
		out.Chains = append(out.Chains, c)
	}
	for _, s := range rs.Sets {
		if used[s.Name] {
			s.Name = strings.TrimSuffix(s.Name, stage)
			out.Sets = append(out.Sets, s)
		}
	}
	slices.SortFunc(out.Sets, func(a, b ir.Set) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func testReplaceIsAtomicForReaders(t *testing.T, release string) {
	ns := nsOnly(t)
	ctx := context.Background()
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd, DisableElementSync: true, KernelRelease: release})
	staged := release == forceRebuilds || rebuildsOnly(t)
	r := newApplier(t, nftables.Options{NetNSFd: ns.fd}) // reader
	rsA, rsB := sampleRuleset(false), sampleRuleset(true)
	mustApply(t, a, rsA)
	genA, genB := nftables.Fingerprint(rsA), nftables.Fingerprint(rsB)

	stop := make(chan struct{})
	var reads, busy, bad, intermediate atomic.Int64
	var firstBad atomic.Value
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		wantA, wantB := nftables.Normalize(rsA), nftables.Normalize(rsB)
		viewA, viewB := policyView(wantA), policyView(wantB)
		for {
			select {
			case <-stop:
				return
			default:
			}
			g, err := r.Generation(ctx)
			ok := err == nil && (g == genA || g == genB)
			// An intermediate state of a staged rebuild carries the marker
			// of the staged ruleset, neither genA nor genB.
			if ok || err == nil && staged {
				// The full table read back is exactly one of the two, or
				// (staged rebuilds) enforces exactly one of the two.
				cur, cerr := r.Current(ctx)
				ok = cerr == nil && (reflect.DeepEqual(cur, wantA) || reflect.DeepEqual(cur, wantB))
				if cerr != nil {
					err = cerr
				}
				if !ok && cerr == nil && staged {
					v := policyView(cur)
					if ok = reflect.DeepEqual(v, viewA) || reflect.DeepEqual(v, viewB); ok {
						intermediate.Add(1)
					}
				}
			}
			if errors.Is(err, nftables.ErrRulesetChanging) {
				busy.Add(1) // no snapshot obtainable right now: not an inconsistency
				continue
			}
			reads.Add(1)
			if !ok {
				bad.Add(1)
				firstBad.CompareAndSwap(nil, fmt.Sprintf("gen=%q err=%v", g, err))
			}
		}
	}()
	// At least 100 replaces, and more until the reader has completed
	// enough reads: each read waits for commits in flight (commit barriers,
	// see RulesetGen), so on slow hosts few reads fit between replaces.
	replaces := 0
	for ; replaces < 100 || (reads.Load() < 20 && replaces < 2000); replaces++ {
		rs := rsA
		if replaces%2 == 0 {
			rs = rsB
		}
		if err := a.Apply(ctx, rs); err != nil {
			t.Fatal(err)
		}
		if m := a.LastApplyMode(); m != nftables.ModeFull {
			t.Fatalf("mode %q", m)
		}
		if st := a.LastApplyStats(); staged && st.Transactions != 4 {
			t.Fatalf("staged rebuild expected: stats %+v", st)
		}
		time.Sleep(5 * time.Millisecond) // leave readers windows to snapshot
	}
	close(stop)
	wg.Wait()
	t.Logf("%d concurrent reads during %d replaces (%d retried out), %d inconsistent, %d intermediate staged-rebuild states (old or new policy)",
		reads.Load(), replaces, busy.Load(), bad.Load(), intermediate.Load())
	if bad.Load() > 0 {
		t.Fatalf("reader saw inconsistent state: %v", firstBad.Load())
	}
	if reads.Load() < 10 {
		t.Fatalf("only %d successful reads", reads.Load())
	}
}

// (c) traffic: baseline, deny_listed, allow_listed.
func TestTrafficBaselineAndPolicies(t *testing.T) {
	tp := newTopology(t)
	for _, p := range []int{sshPort, policyPort, otherPort} {
		tp.listen(t, p)
	}
	a := tp.applier(t, nftables.Options{})
	// No table yet: everything reachable.
	expectReach(t, tp, clientB, serverV4, otherPort, true)

	t.Run("baseline", func(t *testing.T) {
		mustApply(t, a, buildRuleset(pfx("10.99.0.0/24", "fd00:99::/64")))
		expectReach(t, tp, clientA, serverV4, sshPort, true)
		expectReach(t, tp, clientA6, serverV6, sshPort, true)
		expectReach(t, tp, clientA, serverV4, otherPort, false)
		expectReach(t, tp, clientA6, serverV6, otherPort, false)
		expectReach(t, tp, clientA, serverV4, policyPort, false)
	})
	t.Run("baseline safe list is specific", func(t *testing.T) {
		mustApply(t, a, buildRuleset(pfx(clientA.String())))
		expectReach(t, tp, clientA, serverV4, sshPort, true)
		expectReach(t, tp, clientB, serverV4, sshPort, false)
	})
	t.Run("deny_listed", func(t *testing.T) {
		mustApply(t, a, buildRuleset(pfx("10.99.0.0/24"),
			policySpec{name: "web", port: policyPort, deny: pfx(clientB.String(), clientB6.String())}))
		expectReach(t, tp, clientA, serverV4, policyPort, true)
		expectReach(t, tp, clientA6, serverV6, policyPort, true)
		expectReach(t, tp, clientB, serverV4, policyPort, false)
		expectReach(t, tp, clientB6, serverV6, policyPort, false)
		expectReach(t, tp, clientA, serverV4, otherPort, false)
		expectReach(t, tp, clientB, serverV4, sshPort, true) // safe list first
	})
	t.Run("allow_listed", func(t *testing.T) {
		mustApply(t, a, buildRuleset(pfx("10.99.0.0/24"),
			policySpec{name: "web", port: policyPort, allowListed: true, allow: pfx(clientA.String(), clientA6.String())}))
		expectReach(t, tp, clientA, serverV4, policyPort, true)
		expectReach(t, tp, clientA6, serverV6, policyPort, true)
		expectReach(t, tp, clientB, serverV4, policyPort, false)
		expectReach(t, tp, clientB6, serverV6, policyPort, false)
	})
	t.Run("allow with deny exception", func(t *testing.T) {
		mustApply(t, a, buildRuleset(pfx("10.99.0.0/24"),
			policySpec{name: "web", port: policyPort, allowListed: true, allow: pfx("10.99.0.0/24"), deny: pfx(clientB.String())}))
		expectReach(t, tp, clientA, serverV4, policyPort, true)
		expectReach(t, tp, clientB, serverV4, policyPort, false)
	})
	t.Run("blocked port stays blocked across replaces", func(t *testing.T) {
		rs := buildRuleset(pfx("10.99.0.0/24"))
		mustApply(t, a, rs)
		// Re-applying the same ruleset would be a no-op; force replaces.
		a := tp.applier(t, nftables.Options{DisableElementSync: true})
		stop := make(chan struct{})
		var leaks atomic.Int64
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if c, err := tp.dial(clientA, serverV4, otherPort, 50*time.Millisecond); err == nil {
					leaks.Add(1)
					c.Close()
				}
			}
		}()
		for i := 0; i < 50; i++ {
			if err := a.Apply(context.Background(), rs); err != nil {
				t.Error(err)
			}
			if m := a.LastApplyMode(); m != nftables.ModeFull {
				t.Fatalf("mode %q", m)
			}
		}
		close(stop)
		wg.Wait()
		if leaks.Load() > 0 {
			t.Fatalf("%d connections to a blocked port succeeded during replaces", leaks.Load())
		}
	})
}

// streamer holds a TCP connection open, sends a line every 100ms and
// records when echoes come back.
type streamer struct {
	conn  net.Conn
	mu    sync.Mutex
	times []time.Time
	stop  chan struct{}
	done  chan struct{}
}

func startStreamer(t *testing.T, tp *topology, src, dst netip.Addr, port int) *streamer {
	t.Helper()
	c, err := tp.dial(src, dst, port, time.Second)
	if err != nil {
		t.Fatalf("dial %v -> %v:%d: %v", src, dst, port, err)
	}
	s := &streamer{conn: c, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		r := bufio.NewReader(c)
		for {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			s.mu.Lock()
			s.times = append(s.times, time.Now())
			s.mu.Unlock()
		}
	}()
	go func() {
		defer close(s.done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				if _, err := fmt.Fprintf(c, "line %d\n", i); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(s.close)
	return s
}

func (s *streamer) close() {
	select {
	case <-s.stop:
	default:
		close(s.stop)
	}
	<-s.done
	s.conn.Close()
}

// echoesBetween counts echoes received in [from, to).
func (s *streamer) echoesBetween(from, to time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, ts := range s.times {
		if !ts.Before(from) && ts.Before(to) {
			n++
		}
	}
	return n
}

// (d) THE ordering test (spec section 5): revoking an IP drops an
// already-established connection immediately, in both policy modes, while
// an unaffected connection keeps flowing. Each case runs through both apply
// paths: the element-only update (what a list change normally takes) and
// the full replace.
func TestLongLivedConnectionRevoked(t *testing.T) {
	cases := []struct {
		name          string
		before, after *ir.Ruleset
	}{
		{
			name: "deny_listed add to deny set",
			before: buildRuleset(pfx("192.0.2.0/24"),
				policySpec{name: "web", port: policyPort, deny: pfx("203.0.113.0/24")}),
			after: buildRuleset(pfx("192.0.2.0/24"),
				policySpec{name: "web", port: policyPort, deny: pfx("203.0.113.0/24", clientB.String())}),
		},
		{
			name: "allow_listed remove from allow set",
			before: buildRuleset(pfx("192.0.2.0/24"),
				policySpec{name: "web", port: policyPort, allowListed: true, allow: pfx(clientA.String(), clientB.String())}),
			after: buildRuleset(pfx("192.0.2.0/24"),
				policySpec{name: "web", port: policyPort, allowListed: true, allow: pfx(clientA.String())}),
		},
	}
	for _, tc := range cases {
		for _, mode := range []string{nftables.ModeElements, nftables.ModeFull} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				testRevocation(t, tc.before, tc.after, mode)
			})
		}
	}
}

func testRevocation(t *testing.T, before, after *ir.Ruleset, mode string) {
	tp := newTopology(t)
	tp.listen(t, policyPort)
	a := tp.applier(t, nftables.Options{DisableElementSync: mode == nftables.ModeFull})
	mustApply(t, a, before)

	victim := startStreamer(t, tp, clientB, serverV4, policyPort)
	bystander := startStreamer(t, tp, clientA, serverV4, policyPort)
	t0 := time.Now()
	time.Sleep(600 * time.Millisecond)
	if n := victim.echoesBetween(t0, time.Now()); n < 3 {
		t.Fatalf("victim: only %d echoes before the change", n)
	}

	start := time.Now()
	mustApply(t, a, after)
	applied := time.Now()
	st := a.LastApplyStats()
	t.Logf("apply took %v (mode %s, sets changed %v)", applied.Sub(start), st.Mode, st.ChangedSets)
	if st.Mode != mode && !(rebuildsOnly(t) && st.Mode == nftables.ModeFull) { // kernel < 5.0 rebuilds (D21)
		t.Fatalf("apply mode %q (%s), want %q", st.Mode, st.Reason, mode)
	}
	time.Sleep(1500 * time.Millisecond)
	end := time.Now()

	// In-flight echoes may land just after the commit; after 200ms
	// nothing may get through.
	grace := applied.Add(200 * time.Millisecond)
	if n := victim.echoesBetween(grace, end); n != 0 {
		t.Errorf("victim: %d echoes after revocation (established flow not cut)", n)
	}
	if n := bystander.echoesBetween(grace, end); n < 8 {
		t.Errorf("bystander: only %d echoes after the change, want ~13", n)
	}
	// The kernel did not reset the connection: it is the policy
	// rules, evaluated before ct established accept, that drop it.
	t.Logf("victim echoes: %d before, %d after; bystander after: %d",
		victim.echoesBetween(t0, start), victim.echoesBetween(applied, end), bystander.echoesBetween(applied, end))
}

// (e) large sets: 50,000 IPv4 and 10,000 IPv6 prefixes.
func TestLargeSets(t *testing.T) {
	ns := nsOnly(t)
	ctx := context.Background()
	var v4, v6 []netip.Prefix
	for i := 0; i < 50000; i++ {
		// /24s with a /24 gap between them (not adjacent), from 20.0.0.0.
		n := uint32(20)<<24 + uint32(i)*512
		v4 = append(v4, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), 0}), 24))
	}
	for i := 0; i < 10000; i++ {
		var b [16]byte
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		b[4], b[5] = byte(i>>8), byte(i)
		v6 = append(v6, netip.PrefixFrom(netip.AddrFrom16(b), 48))
	}
	rs := buildRuleset(pfx("10.0.0.0/8"),
		policySpec{name: "big", port: policyPort, deny: append(v4, v6...)})
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	if err := a.Validate(ctx, rs); err != nil {
		t.Fatal(err)
	}
	memBefore := slabNFT(t)
	start := time.Now()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	initial := time.Since(start)
	memAfter := slabNFT(t)

	// Replace with a slightly different large ruleset (the common update).
	rs2 := buildRuleset(pfx("10.0.0.0/8"),
		policySpec{name: "big", port: policyPort, deny: append(v4[1:], v6...)})
	start = time.Now()
	if err := a.Apply(ctx, rs2); err != nil {
		t.Fatal(err)
	}
	replace := time.Since(start)

	start = time.Now()
	g, err := a.Generation(ctx)
	genT := time.Since(start)
	if err != nil || g != nftables.Fingerprint(rs2) {
		t.Fatalf("generation %q %v", g, err)
	}
	start = time.Now()
	cur, err := a.Current(ctx)
	curT := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if want := nftables.Normalize(rs2); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current differs from applied large ruleset")
	}
	t.Logf("large sets (50000 v4 + 10000 v6 prefixes): initial apply %v, update (mode %s) %v, Generation %v, Current %v",
		initial.Round(time.Millisecond), a.LastApplyMode(), replace.Round(time.Millisecond), genT.Round(time.Microsecond), curT.Round(time.Millisecond))
	if memBefore >= 0 && memAfter >= 0 {
		t.Logf("kernel memory (Slab, /proc/meminfo): +%d KiB after initial apply (approximate, host-wide)", memAfter-memBefore)
	}
}

// slabNFT returns the Slab: line of /proc/meminfo in KiB (-1 if unknown).
// Host-wide and noisy; only logged.
func slabNFT(t *testing.T) int64 {
	out, err := exec.Command("sh", "-c", "grep -E '^Slab:' /proc/meminfo").Output()
	if err != nil {
		return -1
	}
	var kb int64
	if _, err := fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(string(out), "Slab:")), "%d", &kb); err != nil {
		return -1
	}
	return kb
}
