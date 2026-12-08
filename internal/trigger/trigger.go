// Package trigger decides when reconcile runs (spec section 3).
package trigger

import (
	"context"
	"math/rand/v2"
	"time"
)

// Func is one reconcile pass.
type Func func(ctx context.Context)

// Static runs f once.
func Static(ctx context.Context, f Func) { f(ctx) }

// Pull runs f immediately, then every interval ± jitterPercent, until ctx is
// done. Jitter spreads a fleet's requests so hosts don't hit the source in
// lockstep.
func Pull(ctx context.Context, interval time.Duration, jitterPercent int, f Func) {
	f(ctx)
	for {
		t := time.NewTimer(Next(interval, jitterPercent, rand.Float64))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			f(ctx)
		}
	}
}

// Next returns interval adjusted by a uniformly random jitter in
// [-jitterPercent, +jitterPercent] percent. rnd returns a value in [0,1).
// The result is never below one second.
func Next(interval time.Duration, jitterPercent int, rnd func() float64) time.Duration {
	if jitterPercent < 0 {
		jitterPercent = 0
	}
	if jitterPercent > 100 {
		jitterPercent = 100
	}
	span := float64(interval) * float64(jitterPercent) / 100
	d := time.Duration(float64(interval) + (rnd()*2-1)*span)
	if d < time.Second {
		d = time.Second
	}
	return d
}
