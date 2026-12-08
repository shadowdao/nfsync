package trigger

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeWatcher emulates a blocking-query source: Watch blocks while the
// index equals lastIndex, until the context deadline (returning lastIndex
// shortly before it, like Consul's wait) or a change.
type fakeWatcher struct {
	mu      sync.Mutex
	index   int
	changed chan struct{}
	err     error
	// spurious makes Watch return lastIndex at once.
	spurious bool
	calls    atomic.Int32
	paths    []string
}

func newFakeWatcher() *fakeWatcher { return &fakeWatcher{index: 10, changed: make(chan struct{})} }

func (w *fakeWatcher) bump() {
	w.mu.Lock()
	w.index++
	close(w.changed)
	w.changed = make(chan struct{})
	w.mu.Unlock()
}

func (w *fakeWatcher) Watch(ctx context.Context, path, last string) (string, error) {
	w.calls.Add(1)
	w.mu.Lock()
	w.paths = append(w.paths, path)
	idx, ch, err, spurious := strconv.Itoa(w.index), w.changed, w.err, w.spurious
	w.mu.Unlock()
	if err != nil {
		return "", err
	}
	if last == "" || last != idx || spurious {
		return idx, nil
	}
	wait := time.Hour
	if dl, ok := ctx.Deadline(); ok {
		wait = time.Until(dl) * 9 / 10
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-t.C:
		return last, nil
	case <-ch:
		w.mu.Lock()
		defer w.mu.Unlock()
		return strconv.Itoa(w.index), nil
	}
}

func quiet() WatchOption { return WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))) }

func fast(o *watchOpts) {
	o.minGap = 20 * time.Millisecond
	o.backoffMin = 10 * time.Millisecond
	o.backoffMax = 40 * time.Millisecond
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWatchReconcilesOnChange(t *testing.T) {
	w := newFakeWatcher()
	var runs atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Watch(ctx, w, "config.json", time.Hour, func(context.Context) { runs.Add(1) }, quiet(), fast)
		close(done)
	}()
	waitFor(t, "initial reconcile", func() bool { return runs.Load() == 1 })
	time.Sleep(50 * time.Millisecond) // the blocking query is waiting
	if runs.Load() != 1 {
		t.Fatalf("runs = %d before any change", runs.Load())
	}
	start := time.Now()
	w.bump()
	waitFor(t, "reconcile after change", func() bool { return runs.Load() == 2 })
	if d := time.Since(start); d > time.Second {
		t.Errorf("change took %v to trigger a reconcile", d)
	}
	w.bump()
	waitFor(t, "second change", func() bool { return runs.Load() == 3 })
	cancel()
	<-done
	for _, p := range w.paths {
		if p != "config.json" {
			t.Errorf("watched %q", p)
		}
	}
}

func TestWatchPeriodicAndContact(t *testing.T) {
	w := newFakeWatcher()
	var runs atomic.Int32
	var contacts []string
	var mu sync.Mutex
	ctx, cancel := context.WithTimeout(context.Background(), 1100*time.Millisecond)
	defer cancel()
	Watch(ctx, w, "config.json", 200*time.Millisecond, func(context.Context) { runs.Add(1) }, quiet(), fast,
		OnContact(func(idx string) { mu.Lock(); contacts = append(contacts, idx); mu.Unlock() }))
	// No change at all: the initial run plus one per interval (~5).
	if n := runs.Load(); n < 4 || n > 7 {
		t.Errorf("runs = %d, want about 6", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(contacts) < 3 {
		t.Errorf("contacts = %v, want one per elapsed wait", contacts)
	}
	for _, c := range contacts {
		if c != "10" {
			t.Errorf("contact index %q, want 10", c)
		}
	}
}

func TestWatchBacksOffOnErrorsAndStillReconciles(t *testing.T) {
	w := newFakeWatcher()
	w.err = errors.New("connection refused")
	var runs atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	Watch(ctx, w, "config.json", 150*time.Millisecond, func(context.Context) { runs.Add(1) }, quiet(), fast)
	// Backoff 10ms doubling to 40ms (±20%) over 600ms: far fewer calls than
	// a tight loop, more than a handful.
	if c := w.calls.Load(); c < 8 || c > 40 {
		t.Errorf("watch calls = %d with backoff", c)
	}
	if n := runs.Load(); n < 3 {
		t.Errorf("runs = %d; the periodic reconcile must continue during source errors", n)
	}
}

func TestWatchRateLimitsSpuriousWakeups(t *testing.T) {
	w := newFakeWatcher()
	w.spurious = true
	var contacts atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	Watch(ctx, w, "config.json", time.Hour, func(context.Context) {}, quiet(), fast,
		OnContact(func(string) { contacts.Add(1) }))
	// minGap 20ms over 300ms: at most ~15 queries (plus the initial read).
	if c := w.calls.Load(); c > 18 {
		t.Errorf("watch calls = %d; spurious wake-ups are not rate limited", c)
	}
	if contacts.Load() < 5 {
		t.Errorf("contacts = %d", contacts.Load())
	}
}

func TestWatchInitialReadFailure(t *testing.T) {
	// The source is down at start: f still runs at once, and the first
	// successful read (index unknown before) reconciles again.
	w := newFakeWatcher()
	w.err = errors.New("down")
	var runs atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		Watch(ctx, w, "config.json", time.Hour, func(context.Context) { runs.Add(1) }, quiet(), fast)
		close(done)
	}()
	waitFor(t, "initial reconcile", func() bool { return runs.Load() == 1 })
	w.mu.Lock()
	w.err = nil
	w.mu.Unlock()
	waitFor(t, "reconcile after recovery", func() bool { return runs.Load() == 2 })
	cancel()
	<-done
}
