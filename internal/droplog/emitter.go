package droplog

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
)

// Counter receives drop-logging counts (report.Reporter implements it).
type Counter interface {
	ObserveDropEvent(policy string)
	ObserveDropsSuppressed(n uint64)
}

// Emitter logs drop events, at most MaxPerSecond per second across all
// rules (the kernel already limits each rule). Events over the cap are
// counted, and the count is logged as one drops_suppressed event when the
// next second starts with an event, or by Flush.
type Emitter struct {
	Log          *slog.Logger
	MaxPerSecond int
	Counter      Counter // optional
	Now          func() time.Time

	mu         sync.Mutex
	window     time.Time
	inWindow   int
	suppressed uint64
}

// Handle logs or counts ev.
func (e *Emitter) Handle(ev Event) {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	t := now().Truncate(time.Second)
	e.mu.Lock()
	if !t.Equal(e.window) {
		e.flushLocked()
		e.window, e.inWindow = t, 0
	}
	if e.inWindow >= e.MaxPerSecond {
		e.suppressed++
		e.mu.Unlock()
		if e.Counter != nil {
			e.Counter.ObserveDropsSuppressed(1)
		}
		return
	}
	e.inWindow++
	e.mu.Unlock()

	attrs := []any{events.Attr(events.Drop), "rule", ev.Rule}
	if ev.Policy != "" {
		attrs = append(attrs, "policy", ev.Policy, "reason", ev.Reason)
	}
	if ev.InIf != "" {
		attrs = append(attrs, "iif", ev.InIf)
	}
	if ev.Src.IsValid() {
		attrs = append(attrs, "src", ev.Src.String(), "dst", ev.Dst.String())
	}
	if ev.Proto != "" {
		attrs = append(attrs, "proto", ev.Proto)
	}
	if ev.SPort != 0 || ev.DPort != 0 {
		attrs = append(attrs, "sport", ev.SPort, "dport", ev.DPort)
	}
	e.Log.Info("packet dropped", attrs...)
	if e.Counter != nil {
		e.Counter.ObserveDropEvent(ev.Policy)
	}
}

// Flush logs a pending drops_suppressed count, if any.
func (e *Emitter) Flush() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.flushLocked()
}

func (e *Emitter) flushLocked() {
	if e.suppressed == 0 {
		return
	}
	e.Log.Warn("drop events suppressed: log.drops.max_events_per_second reached",
		events.Attr(events.DropsSuppressed), "count", e.suppressed, "max_per_second", e.MaxPerSecond)
	e.suppressed = 0
}

// FlushEvery calls Flush every interval until ctx is done, so a burst that
// ends is still reported.
func (e *Emitter) FlushEvery(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			e.Flush()
			return
		case <-t.C:
			e.Flush()
		}
	}
}
