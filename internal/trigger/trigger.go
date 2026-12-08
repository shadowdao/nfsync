// Package trigger decides when reconcile runs (spec section 3): static
// (once), pull (timer with jitter) or watch (blocking queries on a
// source.Watcher, plus a periodic reconcile).
package trigger

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/shadowdao/nfsync/internal/source"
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

// Watch-trigger tuning (see Watch).
const (
	// WatchMinGap is the shortest time between two blocking queries that
	// returned without a change, and between two reconciles caused by
	// changes (Consul's advice against tight loops on spurious wake-ups and
	// rapidly changing keys).
	WatchMinGap = time.Second
	// WatchBackoffMin and WatchBackoffMax bound the retry delay after a
	// failed blocking query (doubling, ±20% jitter).
	WatchBackoffMin = time.Second
	WatchBackoffMax = 60 * time.Second
)

// WatchOption tunes Watch.
type WatchOption func(*watchOpts)

type watchOpts struct {
	onContact  func(index string)
	log        *slog.Logger
	minGap     time.Duration
	backoffMin time.Duration
	backoffMax time.Duration
}

// OnContact registers fn, called with the index after every successful
// blocking query that reported no change: proof that the source was
// reachable even though nothing was fetched (the agent counts it as source
// contact for staleness when the index is the ETag of what it applied).
func OnContact(fn func(index string)) WatchOption {
	return func(o *watchOpts) { o.onContact = fn }
}

// WithLogger sets the logger for watch errors. Default slog.Default().
func WithLogger(l *slog.Logger) WatchOption {
	return func(o *watchOpts) { o.log = l }
}

// Watch reconciles whenever w reports that path changed, and at least every
// interval:
//
//  1. It reads the current index of path (non-blocking), then runs f, so a
//     change made after that read wakes the first blocking query.
//  2. It then loops on blocking queries bounded by the next periodic
//     reconcile (the last run plus interval). A changed index runs f
//     (at most once per WatchMinGap); an unchanged one (wait elapsed or a
//     spurious wake-up) calls the OnContact hook. When the periodic
//     reconcile is due (within interval/10), f runs whatever happened, so
//     staleness, manifest expiry and re-enforcement are checked even if the
//     source is down or never changes.
//  3. A failed query is retried after a backoff (WatchBackoffMin doubling
//     to WatchBackoffMax, ±20% jitter), never past the next periodic
//     reconcile. The index is kept: an index the source no longer
//     recognises just returns at once with the current one.
//
// interval <= 0 means 5 minutes. Watch returns when ctx is done.
func Watch(ctx context.Context, w source.Watcher, path string, interval time.Duration, f Func, opts ...WatchOption) {
	o := watchOpts{log: slog.Default(), minGap: WatchMinGap, backoffMin: WatchBackoffMin, backoffMax: WatchBackoffMax}
	for _, fn := range opts {
		fn(&o)
	}
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	contact := func(idx string) {
		if o.onContact != nil {
			o.onContact(idx)
		}
	}

	last := ""
	if idx, err := w.Watch(ctx, path, ""); err == nil {
		last = idx
	} else if ctx.Err() == nil {
		o.log.Warn("watch: initial read failed", "path", path, "err", err)
	}
	var lastRun time.Time
	run := func() {
		f(ctx)
		lastRun = time.Now()
	}
	run()

	var backoff time.Duration
	for ctx.Err() == nil {
		due := lastRun.Add(interval)
		if time.Until(due) <= interval/10 {
			run()
			continue
		}
		wctx, cancel := context.WithDeadline(ctx, due)
		start := time.Now()
		idx, err := w.Watch(wctx, path, last)
		deadlineHit := wctx.Err() != nil
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if deadlineHit {
				continue // the periodic reconcile is due; not a source failure
			}
			backoff = min(max(backoff*2, o.backoffMin), o.backoffMax)
			d := min(time.Duration(float64(backoff)*(0.8+0.4*rand.Float64())), time.Until(due))
			o.log.Warn("watch: blocking query failed; retrying", "path", path, "retry_in", d.Round(time.Millisecond), "err", err)
			sleep(ctx, d)
			continue
		}
		backoff = 0
		if idx == last {
			contact(idx)
			sleep(ctx, o.minGap-time.Since(start))
			continue
		}
		last = idx
		sleep(ctx, o.minGap-time.Since(lastRun))
		run()
	}
}

// sleep waits d (nothing if d <= 0) or until ctx is done.
func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
