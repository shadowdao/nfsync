//go:build integration

package integration_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
)

// TestDiagLeak is a diagnostic, not a regression test: it runs only when
// selected explicitly (NFSYNC_IT_RUN=TestDiagLeak). While C (denied by the
// deny set in every committed state) sends a constant stream, it applies
// different transaction shapes with `nft -f` and reports how many of C's
// packets got through during each, to find which part of a full replace
// opens the datapath on some kernels.
//
// Shapes A-I are raw `nft -f` transactions and report kernel facts, not
// nfsync's behaviour: A and B (flush an in-use set and refill it) leak on
// 5.14-6.12, D-F (a rule looking up a set created in the same transaction)
// on 6.18 and 7.0 (spec decisions D16, D19). nfsync uses none of them. J is
// a raw delta that deletes and re-adds C's interval reshaped (deleted and
// added intervals overlapping: leaks single packets on 6.1 and 6.8, so
// nfsync no longer writes such deltas, D22). K-M are nfsync's behaviour
// through the applier: element updates next to C (K; deltas where only
// the neighbours move, staged rebuilds where C's interval changes shape),
// replacing every element but C (L) and a full replace that re-adds the
// rules and updates the kept set (M); G is the staged set rebuild.
func TestDiagLeak(t *testing.T) {
	if os.Getenv("NFSYNC_IT_RUN") != "TestDiagLeak" {
		t.Skip("diagnostic; run with NFSYNC_IT_RUN=TestDiagLeak")
	}
	tp := newTopology(t)
	ctx := context.Background()
	cif := ifaceOf(t, tp.client, clientA)
	tp.client.run(t, "ip", "addr", "add", dpAddrE.String()+"/24", "dev", cif)
	lis := startUDPCounter(t, tp)

	const n = 50000
	common := []netip.Prefix{host(clientB)}
	l1 := slices.Concat(common, pfx("10.99.0.5", "10.99.0.98"), largeV4(n-3, false))
	l2 := slices.Concat(common, pfx("10.99.0.7", "10.99.0.102"), largeV4(n-3, true))
	l0 := l1[1:]
	// K, L and M measure element deltas, also on kernels before 5.0 where
	// the default applier would rebuild instead (D21): deltas forced.
	full := tp.applier(t, nftables.Options{DisableElementSync: true, KernelRelease: forceDeltas})
	mustApply(t, full, dpRuleset(l0))

	var cEst, d, e *net.UDPConn
	if err := tp.client.do(func() (err error) {
		if cEst, err = dialUDP(clientB, 0); err != nil {
			return err
		}
		if d, err = dialUDP(clientA, 0); err != nil {
			return err
		}
		e, err = dialUDP(dpAddrE, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct {
		c  *net.UDPConn
		id int
	}{{cEst, probeCEst}, {d, probeD}, {e, probeE}} {
		if err := warmUp(w.c, w.id); err != nil {
			t.Fatalf("warm-up: %v", err)
		}
	}
	mustApply(t, full, dpRuleset(l1))
	t.Logf("initial inbound + pol_dp:\n%s\n%s", nftCLI(t, tp.server, "-a", "list", "chain", "inet", "nfsync", "inbound"),
		nftCLI(t, tp.server, "-a", "list", "chain", "inet", "nfsync", "pol_dp"))

	elems := func(l []netip.Prefix) string {
		s := make([]string, len(l))
		for i, p := range l {
			s[i] = p.String()
		}
		return strings.Join(s, ", ")
	}
	e1, e2 := elems(l1), elems(l2)
	nftF := func(script string) time.Duration {
		start := time.Now()
		cmd := exec.Command("nsenter", "--net=/proc/"+fmt.Sprint(tp.server.pid)+"/ns/net", "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -f: %v: %s\nscript head: %.400s", err, out, script)
		}
		return time.Since(start)
	}
	const T = "inet nfsync"
	rules := func(set string) string {
		return fmt.Sprintf("add rule %s pol_dp ip saddr @%s counter drop\nadd rule %s pol_dp accept\n", T, set, T)
	}
	newSet := func(name, el string) string {
		// size: render.SetSize(50000). 4.18 counts an interval's end element
		// against the size (2n+1 for n prefixes), so 65536 is too small there.
		return fmt.Sprintf("add set %s %s { type ipv4_addr; flags interval; size 262144; elements = { %s } }\n", T, name, el)
	}
	// Start every shape from: pol_dp = rules(list_dp_deny_v4), set holds l1.
	reset := func() { // not measured: may create the set and reference it in one tx
		nftF(fmt.Sprintf("flush chain %s pol_dp\nadd set %s list_dp_deny_v4 { type ipv4_addr; flags interval; size 262144; }\nflush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n",
			T, T, T, T, e1) + rules("list_dp_deny_v4"))
	}
	prev := "list_dp_deny_v4"
	jumpRE := regexp.MustCompile(`(?m)(?:comment "policy:dp"|comment "diagjump").*# handle (\d+)$`)
	jumpHandle := func() int {
		m := jumpRE.FindStringSubmatch(nftCLI(t, tp.server, "-a", "list", "chain", "inet", "nfsync", "inbound"))
		if m == nil {
			t.Fatalf("no policy jump rule in inbound:\n%s", nftCLI(t, tp.server, "-a", "list", "chain", "inet", "nfsync", "inbound"))
		}
		h, _ := strconv.Atoi(m[1])
		return h
	}
	// For K: nfsync's applier updating elements next to C (decisions D17,
	// D22): neighbours moving (deltas) and C's covering interval changing
	// shape (staged rebuilds).
	da := tp.applier(t, nftables.Options{KernelRelease: forceDeltas})
	base := l1[3:] // without C, .5 and .98
	deltaStates := []*ir.Ruleset{
		dpRuleset(slices.Concat(pfx("10.99.0.3/32", "10.99.0.4/32", "10.99.0.98/32"), base)),
		dpRuleset(slices.Concat(pfx("10.99.0.3/32", "10.99.0.5/32", "10.99.0.102/32"), base)),
		dpRuleset(slices.Concat(pfx("10.99.0.2/31", "10.99.0.4/31", "10.99.0.98/32"), base)),
		dpRuleset(slices.Concat(pfx("10.99.0.2/31", "10.99.0.5/32", "10.99.0.102/32"), base)),
		dpRuleset(slices.Concat(pfx("10.99.0.3/32", "10.99.0.4/30", "10.99.0.98/32"), base)),
		dpRuleset(slices.Concat(pfx("10.99.0.0/30", "10.99.0.5/32", "10.99.0.102/32"), base)),
	}
	// nfsyncUpdate accepts what nfsync may do for an element change on a
	// modern kernel: a delta, or a staged rebuild where the deleted and
	// added intervals overlap (D22).
	nfsyncUpdate := func(st nftables.ApplyStats, mode string) bool {
		if st.RebuiltSets != nil {
			return st.Mode == nftables.ModeFull && st.Transactions == 4 && strings.Contains(st.Reason, "overlap (D22)")
		}
		return st.Mode == mode && st.Transactions == 1
	}
	var jconn nftables.Conn // shape J's netlink connection
	// For L and M: the two lists (C their only common element).
	lists := [2]*ir.Ruleset{dpRuleset(l2), dpRuleset(l1)}
	shapes := []struct {
		name string
		step func(i int, el string) string
		// apply, if set, replaces step: it makes the update itself and
		// returns how long it took.
		apply func(i int) time.Duration
	}{
		{"A elements only (flush set + add)", func(i int, el string) string {
			return fmt.Sprintf("flush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n", T, T, el)
		}, nil},
		{"B rules re-added, same set, elements swapped", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\nflush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n", T, T, T, el) + rules("list_dp_deny_v4")
		}, nil},
		{"C rules re-added, same set, same elements", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\n", T) + rules("list_dp_deny_v4")
		}, nil},
		{"D set deleted + re-created same name", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\ndelete set %s list_dp_deny_v4\n", T, T) + newSet("list_dp_deny_v4", el) + rules("list_dp_deny_v4")
		}, nil},
		{"E new set under a new name, old deleted", func(i int, el string) string {
			next := fmt.Sprintf("diag_%d", i%2)
			s := newSet(next, el) + fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next) + fmt.Sprintf("delete set %s %s\n", T, prev)
			prev = next
			return s
		}, nil},
		{"F new set under a new name, old kept", func(i int, el string) string {
			next := fmt.Sprintf("diagk_%d", i)
			return newSet(next, el) + fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next)
		}, nil},
		{"G set created in its own tx, then rules switch + old deleted", func(i int, el string) string {
			next := fmt.Sprintf("diagg_%d", i)
			nftF(newSet(next, el)) // committed on its own first
			s := fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next)
			if prev != "" {
				s += fmt.Sprintf("delete set %s %s\n", T, prev)
			}
			prev = next
			return s
		}, nil},
		{"H jump rule replaced, anonymous port set", func(i int, el string) string {
			return fmt.Sprintf("replace rule %s inbound handle %d ct direction original udp dport { %d, %d } jump pol_dp comment \"diagjump\"\n",
				T, jumpHandle(), dpPort, dpPort+1)
		}, nil},
		{"I jump rule replaced, single port", func(i int, el string) string {
			return fmt.Sprintf("replace rule %s inbound handle %d ct direction original udp dport %d jump pol_dp comment \"diagjump\"\n",
				T, jumpHandle(), dpPort)
		}, nil},
		// (`nft -f` is no good for this shape: with a 50k-element interval
		// set, nft takes seconds per update in userspace.)
		{"J delta: delete+add a few intervals next to C (netlink)", nil, func(i int) time.Duration {
			// Between {.3, .5} and {.2/31, .4/31}: C's interval and its
			// neighbour change shape, sharing boundary keys.
			iv := func(first, end byte) []nft.SetElement {
				return []nft.SetElement{{Key: []byte{10, 99, 0, first}}, {Key: []byte{10, 99, 0, end}, IntervalEnd: true}}
			}
			a := slices.Concat(iv(3, 4), iv(5, 6))
			b := slices.Concat(iv(2, 4), iv(4, 6))
			if i%2 == 1 {
				a, b = b, a
			}
			if jconn == nil {
				c, err := nftables.DialNetlink(tp.server.fd, 0)
				if err != nil {
					t.Fatal(err)
				}
				jconn = c
				t.Cleanup(func() { _ = c.CloseLasting() })
			}
			c := jconn
			set := &nft.Set{Table: &nft.Table{Name: "nfsync", Family: nft.TableFamilyINet}, Name: "list_dp_deny_v4", KeyType: nft.TypeIPAddr, Interval: true}
			start := time.Now()
			if err := c.SetDeleteElements(set, a); err != nil {
				t.Fatal(err)
			}
			if err := c.SetAddElements(set, b); err != nil {
				t.Fatal(err)
			}
			if err := c.Flush(); err != nil {
				t.Fatalf("delta batch: %v", err)
			}
			return time.Since(start)
		}},
		{"K nfsync element updates next to C: deltas + overlap rebuilds", nil, func(i int) time.Duration {
			if err := da.Apply(ctx, deltaStates[i%len(deltaStates)]); err != nil {
				t.Fatalf("delta apply: %v", err)
			}
			if st := da.LastApplyStats(); !nfsyncUpdate(st, nftables.ModeElements) {
				t.Fatalf("delta apply: stats %+v", st)
			}
			return da.LastApplyStats().Duration
		}},
		{"L nfsync replacing every element but C", nil, func(i int) time.Duration {
			if err := da.Apply(ctx, lists[i%2]); err != nil {
				t.Fatalf("delta apply: %v", err)
			}
			if st := da.LastApplyStats(); !nfsyncUpdate(st, nftables.ModeElements) || st.ElementsWritten < n {
				t.Fatalf("delta apply: stats %+v", st)
			}
			return da.LastApplyStats().Duration
		}},
		{"M full replace: rules re-added + kept set updated", nil, func(i int) time.Duration {
			if err := full.Apply(ctx, lists[i%2]); err != nil {
				t.Fatalf("full apply: %v", err)
			}
			if st := full.LastApplyStats(); !nfsyncUpdate(st, nftables.ModeFull) || st.ElementsWritten < n {
				t.Fatalf("full apply: stats %+v", st)
			}
			return full.LastApplyStats().Duration
		}},
	}
	p := startProbers(t, tp, cEst, d, e)
	defer p.close(t)
	var report []string
	for _, sh := range shapes {
		if sh.name[0] == 'G' {
			prev = "" // G deletes only the sets it created
		}
		if strings.IndexByte("ABCDHIJKLM", sh.name[0]) >= 0 {
			// D leaves list_dp_deny_v4 in place; E/F switch to diag_* sets.
			reset()
		}
		// reset() rewrote the table behind the appliers' back (its
		// rules are not nfsync's): a first, unmeasured update brings it
		// back to nfsync's ruleset.
		switch sh.name[0] {
		case 'K':
			da.ForgetState()
			if err := da.Apply(ctx, deltaStates[len(deltaStates)-1]); err != nil {
				t.Fatal(err)
			}
		case 'L':
			da.ForgetState()
			mustApply(t, da, lists[1])
		case 'M':
			full.ForgetState()
			mustApply(t, full, lists[1])
		}
		time.Sleep(300 * time.Millisecond)
		before := lis.snapshot()
		var durs []time.Duration
		start := time.Now()
		for i := 0; time.Since(start) < 8*time.Second; i++ {
			el := e2
			if i%2 == 1 {
				el = e1
			}
			if sh.apply != nil {
				durs = append(durs, sh.apply(i))
				continue
			}
			durs = append(durs, nftF(sh.step(i, el)))
		}
		time.Sleep(300 * time.Millisecond)
		after := lis.snapshot()
		c := after[probeCEst] - before[probeCEst] + after[probeCFresh] - before[probeCFresh]
		dd := after[probeD] - before[probeD]
		slices.Sort(durs)
		report = append(report, fmt.Sprintf("%-60s updates %3d (median %v): C delivered %6d (est %d, fresh %d), D delivered %6d",
			sh.name, len(durs), durs[len(durs)/2].Round(time.Millisecond), c,
			after[probeCEst]-before[probeCEst], after[probeCFresh]-before[probeCFresh], dd))
	}
	t.Logf("kernel %s\n%s", strings.TrimSpace(tp.server.run(t, "uname", "-r")), strings.Join(report, "\n"))
	_ = ctx
}
