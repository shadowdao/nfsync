//go:build integration

package integration_test

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/droplog"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/render"
)

// dropLogRuleset renders a deny_listed policy on policyPort that denies
// clientB, with drop logging on (including the default drop).
func dropLogRuleset(t *testing.T, group uint16) *render.Input {
	t.Helper()
	return &render.Input{
		Table: nftables.DefaultTable, DefaultInbound: config.InboundDrop,
		SafeList: []config.SafeEntry{{Name: "mgmt", Proto: "tcp",
			Ports: []config.PortRange{{From: sshPort, To: sshPort}}, Sources: []string{"192.0.2.0/24"}}},
		Lists: map[string]lists.List{"bad": lists.Normalize([]netip.Prefix{host(clientB)})},
		Policies: []render.PolicyInput{{Policy: config.Policy{
			Name: "web", Mode: config.PolicyDenyListed, Deny: []string{"bad"},
			Ports: config.Ports{TCP: []config.PortRange{{From: policyPort, To: policyPort}}}}}},
		DropLog: &render.DropLog{Group: group, Rate: 5, Burst: 10, DefaultInbound: true},
	}
}

// The log rules apply, read back identically (no false drift), and print
// as text nft accepts.
func TestDropLogRulesKernel(t *testing.T) {
	ns := nsOnly(t)
	rs, err := render.Render(*dropLogRuleset(t, 2711))
	if err != nil {
		t.Fatal(err)
	}
	a := newApplier(t, nftables.Options{NetNSFd: ns.fd})
	mustApply(t, a, rs)
	cur, err := a.Current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, got := nftables.Normalize(rs), nftables.Normalize(cur)
	gotChains := map[string][]ir.Rule{}
	for _, c := range got.Chains {
		gotChains[c.Name] = c.Rules
	}
	logs := 0
	for _, c := range want.Chains {
		for _, r := range c.Rules {
			if r.Log != nil {
				logs++
			}
		}
		if !reflect.DeepEqual(c.Rules, gotChains[c.Name]) {
			t.Fatalf("chain %s read back differently\nwant %+v\ngot  %+v", c.Name, c.Rules, gotChains[c.Name])
		}
	}
	if logs < 2 {
		t.Fatalf("only %d log rules rendered", logs)
	}
	if _, err := exec.LookPath("nft"); err == nil {
		out := nftCLI(t, ns, "list", "table", "inet", "nfsync")
		if !strings.Contains(out, `log prefix "nfsync policy:web deny bad" group 2711 snaplen 128`) {
			t.Fatalf("nft listing lacks the log statement:\n%s", out)
		}
		cmd := exec.Command("nsenter", "-t", fmt.Sprint(ns.pid), "-n", "--", "nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(strings.Replace(render.Text(rs), "table inet nfsync", "table inet nfsync_textcheck", 1))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c rejects the text form: %v\n%s", err, out)
		}
	}
}

// Dropped packets arrive over NFLOG as events with the rule, policy,
// addresses and ports; the per-rule kernel limit applies.
func TestDropLogEvents(t *testing.T) {
	tp := newTopology(t)
	tp.listen(t, policyPort)
	const group = 2712
	l, err := droplog.Listen(droplog.Options{Group: group, Marker: render.DropLogPrefix, CopySize: render.DropLogSnaplen, NetNS: tp.server.fd})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []droplog.Event
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- l.Run(ctx, func(ev droplog.Event) { mu.Lock(); got = append(got, ev); mu.Unlock() }, nil)
	}()
	defer func() { cancel(); <-done }()

	// A second listener on the same group is refused with a clear error.
	if _, err := droplog.Listen(droplog.Options{Group: group, NetNS: tp.server.fd}); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Errorf("second bind: %v", err)
	}

	rs, err := render.Render(*dropLogRuleset(t, group))
	if err != nil {
		t.Fatal(err)
	}
	a := tp.applier(t, nftables.Options{})
	mustApply(t, a, rs)

	expectReach(t, tp, clientA, serverV4, policyPort, true)  // allowed: not logged
	expectReach(t, tp, clientB, serverV4, policyPort, false) // denied by the list
	expectReach(t, tp, clientA, serverV4, otherPort, false)  // default_inbound drop

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		var deny, def *droplog.Event
		for i := range got {
			switch got[i].Rule {
			case "policy:web deny bad":
				deny = &got[i]
			case "default_inbound:drop":
				def = &got[i]
			}
		}
		n := len(got)
		mu.Unlock()
		if deny != nil && def != nil {
			if deny.Policy != "web" || deny.Src != clientB || deny.Dst != serverV4 || deny.Proto != "tcp" || deny.DPort != policyPort || deny.SPort == 0 {
				t.Fatalf("deny event %+v", *deny)
			}
			if def.Src != clientA || def.DPort != otherPort || def.Policy != "" {
				t.Fatalf("default drop event %+v", *def)
			}
			for _, ev := range got {
				if ev.Src == clientA && ev.DPort == policyPort {
					t.Fatalf("allowed traffic logged: %+v", ev)
				}
			}
			t.Logf("%d events; deny: %+v", n, *deny)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("events not received in time: %+v", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
