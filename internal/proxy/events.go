package proxy

import (
	"log/slog"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
)

// Event names of the proxy (design note section 3.7).
const (
	evConn       = events.ProxyConn
	evConfig     = events.ProxyConfig
	evStale      = events.ProxyStale
	evRevoke     = events.ProxyRevoke
	evLimit      = events.ProxyLimit
	evSuppressed = events.ProxySuppressed
)

// bucket is a token bucket.
type bucket struct {
	rate, burst float64
	tokens      float64
	last        time.Time
}

func (b *bucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = b.burst
	} else {
		b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// eventLimiter rate-limits connection events: one bucket per listener for
// denials and header errors (10/s, burst 50) and a global bucket of
// local.log_rate for every connection event. Dropped events are counted
// and summarised every 10 s.
type eventLimiter struct {
	now        func() time.Time
	mu         sync.Mutex
	global     bucket
	perDeny    map[string]*bucket
	suppressed map[string]int // by reason
	lastSum    time.Time
	total      uint64
}

// EventsSuppressed is the number of connection events not logged because
// of the rate limits.
func (p *Proxy) EventsSuppressed() uint64 {
	p.logs.mu.Lock()
	defer p.logs.mu.Unlock()
	return p.logs.total
}

func newEventLimiter(now func() time.Time) *eventLimiter {
	return &eventLimiter{now: now, global: bucket{rate: 1000, burst: 1000},
		perDeny: map[string]*bucket{}, suppressed: map[string]int{}}
}

// allow reports whether a connection event may be logged. denial selects
// the per-listener bucket too. It returns a summary to log, if one is due.
func (e *eventLimiter) allow(listener string, denial bool, rate int) (ok bool, summary map[string]int) {
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if r := float64(rate); r > 0 && r != e.global.rate {
		e.global.rate, e.global.burst = r, r
	}
	ok = true
	if denial {
		b := e.perDeny[listener]
		if b == nil {
			b = &bucket{rate: 10, burst: 50}
			e.perDeny[listener] = b
		}
		if !b.take(now) {
			ok = false
			e.suppressed["listener_denials"]++
		}
	}
	if ok && !e.global.take(now) {
		ok = false
		e.suppressed["global"]++
	}
	if !ok {
		e.total++
	}
	if len(e.suppressed) > 0 && now.Sub(e.lastSum) >= 10*time.Second {
		summary = e.suppressed
		e.suppressed = map[string]int{}
		e.lastSum = now
	}
	return ok, summary
}

// dropped counts a connection event the log queue had no room for.
func (e *eventLimiter) dropped() {
	e.mu.Lock()
	e.suppressed["log_queue_full"]++
	e.total++
	e.mu.Unlock()
}

func (p *Proxy) logSuppressed(sum map[string]int, log *slog.Logger) {
	if sum == nil {
		return
	}
	args := []any{events.Attr(evSuppressed)}
	for k, v := range sum {
		args = append(args, k, v)
	}
	log.Warn("proxy connection events suppressed", args...)
}

func (p *Proxy) limitEvent(listener, scope string, log *slog.Logger) {
	ok, sum := p.logs.allow(listener, true, p.logRate())
	p.logSuppressed(sum, log)
	if ok {
		log.Warn("proxy connection limit reached; new connections wait", events.Attr(evLimit),
			"listener", listener, "scope", scope)
	}
}

func (p *Proxy) logRate() int {
	if s := p.snap.Load(); s != nil {
		return s.cfg.Local.LogRate
	}
	return 0
}
