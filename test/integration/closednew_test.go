//go:build integration

package integration_test

import (
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/render"
)

// on_failure "closed_new" (issue #1): when a policy fails closed this way,
// established connections to its ports keep flowing and new ones are
// dropped. With "closed", both are dropped.
func TestFailedClosedNewKeepsEstablished(t *testing.T) {
	for _, tc := range []struct {
		state           render.PolicyState
		wantEstablished bool
	}{
		{render.FailedClosedNew, true},
		{render.FailedClosed, false},
	} {
		name := map[render.PolicyState]string{render.FailedClosedNew: "closed_new", render.FailedClosed: "closed"}[tc.state]
		t.Run(name, func(t *testing.T) {
			tp := newTopology(t)
			tp.listen(t, policyPort)
			a := tp.applier(t, nftables.Options{})
			mustApply(t, a, buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "web", port: policyPort}))

			flow := startStreamer(t, tp, clientA, serverV4, policyPort)
			t0 := time.Now()
			time.Sleep(600 * time.Millisecond)
			if n := flow.echoesBetween(t0, time.Now()); n < 3 {
				t.Fatalf("only %d echoes before the change", n)
			}

			rs, err := render.Render(render.Input{
				Table: nftables.DefaultTable, DefaultInbound: config.InboundDrop,
				SafeList: []config.SafeEntry{{Name: "mgmt", Proto: "tcp",
					Ports: []config.PortRange{{From: sshPort, To: sshPort}}, Sources: []string{"192.0.2.0/24"}}},
				Policies: []render.PolicyInput{{State: tc.state, Policy: config.Policy{
					Name: "web", Mode: config.PolicyDenyListed,
					Ports: config.Ports{TCP: []config.PortRange{{From: policyPort, To: policyPort}}}}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			mustApply(t, a, rs)
			applied := time.Now()
			time.Sleep(1500 * time.Millisecond)
			n := flow.echoesBetween(applied.Add(200*time.Millisecond), time.Now())
			if tc.wantEstablished && n < 8 {
				t.Errorf("established flow: only %d echoes after the policy failed closed (new only), want ~13", n)
			}
			if !tc.wantEstablished && n != 0 {
				t.Errorf("established flow: %d echoes after the policy failed closed, want 0", n)
			}
			expectReach(t, tp, clientB, serverV4, policyPort, false)
		})
	}
}
