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

	"github.com/shadowdao/nfsync/internal/apply/nftables"
)

// TestDiagLeak is a diagnostic, not a regression test: it runs only when
// selected explicitly (NFSYNC_IT_RUN=TestDiagLeak). While C (denied by the
// deny set in every committed state) sends a constant stream, it applies
// different transaction shapes with `nft -f` and reports how many of C's
// packets got through during each, to find which part of a full replace
// opens the datapath on some kernels.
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
	full := tp.applier(t, nftables.Options{DisableElementSync: true})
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
		return fmt.Sprintf("add set %s %s { type ipv4_addr; flags interval; size 65536; elements = { %s } }\n", T, name, el)
	}
	// Start every shape from: pol_dp = rules(list_dp_deny_v4), set holds l1.
	reset := func() { // not measured: may create the set and reference it in one tx
		nftF(fmt.Sprintf("flush chain %s pol_dp\nadd set %s list_dp_deny_v4 { type ipv4_addr; flags interval; size 65536; }\nflush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n",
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
	shapes := []struct {
		name string
		step func(i int, el string) string
	}{
		{"A elements only (flush set + add)", func(i int, el string) string {
			return fmt.Sprintf("flush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n", T, T, el)
		}},
		{"B rules re-added, same set, elements swapped", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\nflush set %s list_dp_deny_v4\nadd element %s list_dp_deny_v4 { %s }\n", T, T, T, el) + rules("list_dp_deny_v4")
		}},
		{"C rules re-added, same set, same elements", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\n", T) + rules("list_dp_deny_v4")
		}},
		{"D set deleted + re-created same name", func(i int, el string) string {
			return fmt.Sprintf("flush chain %s pol_dp\ndelete set %s list_dp_deny_v4\n", T, T) + newSet("list_dp_deny_v4", el) + rules("list_dp_deny_v4")
		}},
		{"E new set under a new name, old deleted", func(i int, el string) string {
			next := fmt.Sprintf("diag_%d", i%2)
			s := newSet(next, el) + fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next) + fmt.Sprintf("delete set %s %s\n", T, prev)
			prev = next
			return s
		}},
		{"F new set under a new name, old kept", func(i int, el string) string {
			next := fmt.Sprintf("diagk_%d", i)
			return newSet(next, el) + fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next)
		}},
		{"G set created in its own tx, then rules switch + old deleted", func(i int, el string) string {
			next := fmt.Sprintf("diagg_%d", i)
			nftF(newSet(next, el)) // committed on its own first
			s := fmt.Sprintf("flush chain %s pol_dp\n", T) + rules(next)
			if prev != "" {
				s += fmt.Sprintf("delete set %s %s\n", T, prev)
			}
			prev = next
			return s
		}},
		{"H jump rule replaced, anonymous port set", func(i int, el string) string {
			return fmt.Sprintf("replace rule %s inbound handle %d ct direction original udp dport { %d, %d } jump pol_dp comment \"diagjump\"\n",
				T, jumpHandle(), dpPort, dpPort+1)
		}},
		{"I jump rule replaced, single port", func(i int, el string) string {
			return fmt.Sprintf("replace rule %s inbound handle %d ct direction original udp dport %d jump pol_dp comment \"diagjump\"\n",
				T, jumpHandle(), dpPort)
		}},
	}
	p := startProbers(t, tp, cEst, d, e)
	defer p.close(t)
	var report []string
	for _, sh := range shapes {
		if sh.name[0] == 'G' {
			prev = "" // G deletes only the sets it created
		}
		if strings.IndexByte("ABCDHI", sh.name[0]) >= 0 {
			// D leaves list_dp_deny_v4 in place; E/F switch to diag_* sets.
			reset()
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
