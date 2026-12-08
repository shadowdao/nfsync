package reconcile

// Revocation hook (spec section 8).
//
// Timing relative to the rollback timer (spec 9, D13): revocation runs only
// once a change is final. Element-only and no-op applies (most revocations
// are list changes) have no rollback window, so their flows are killed
// right after the apply. A structural change is revoked only after its
// self-check window has passed: killing earlier would kill flows for a
// change that may still be rolled back, and a rollback cannot resurrect
// killed connections. During the window the new rules already drop the
// revoked flows' packets (layer 1); only the conntrack/socket cleanup
// waits. A rolled-back change kills nothing.
//
// Staleness transitions (a policy failing closed after max_staleness) are
// revoked when they are applied; failing open never revokes.

import (
	"context"
	"encoding/json"

	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/revoke"
)

// appliedView is the enforced state as seen by revocation, with a key that
// changes whenever any verdict could have changed.
type appliedView struct {
	v   *revoke.View
	key string
}

func newAppliedView(in render.Input, des *desired) *appliedView {
	v := &revoke.View{SafeList: in.SafeList, Lists: in.Lists}
	type keyPol struct {
		P any
		S render.PolicyState
	}
	var kp []keyPol
	for _, p := range in.Policies {
		v.Policies = append(v.Policies, revoke.PolicyView{Policy: p.Policy, State: p.State})
		kp = append(kp, keyPol{p.Policy, p.State})
	}
	// Live: entries still in effect per list, which changes when an entry
	// expires (in.Lists is filtered, des.listsByName is not).
	live := make(map[string]int, len(in.Lists))
	for n, l := range in.Lists {
		live[n] = l.Len()
	}
	key, _ := json.Marshal(struct {
		Policies []keyPol
		Lists    map[string]string
		Live     map[string]int
	}{kp, des.shaByName, live})
	return &appliedView{v: v, key: string(key)}
}

// revokeLocked runs the revoker if the enforced state changed since before.
func (a *Agent) revokeLocked(ctx context.Context, before *appliedView, trigger string) {
	if a.d.Revoker == nil || before == nil || a.view == nil || before.key == a.view.key {
		return
	}
	run := a.d.Revoker.Run(ctx, before.v, a.view.v, trigger)
	if run == nil {
		return
	}
	if a.current != nil {
		run.ConfigVersion = a.current.manifest.Version
	}
	a.d.Reporter.ObserveRevocation(run)
	a.d.Reporter.Update(func(s *report.Status) {
		s.FlowsKilled = uint64(run.FlowsKilled)
		s.SocketsKilled = uint64(run.SocketsKilled)
		if s.Revocation == nil {
			st := a.d.Revoker.Status()
			s.Revocation = &st
		}
		s.Revocation.LastRun = run
	})
}
