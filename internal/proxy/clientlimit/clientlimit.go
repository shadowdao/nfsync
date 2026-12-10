// Package clientlimit enforces per-client limits for one proxy listener:
// the number of concurrent connections per client and the number of new
// connections per client per period.
//
// One Table serves one listener. It is safe for concurrent use by any number
// of goroutines (the epoll event loops and the goroutine-per-connection
// fallback engine alike), starts no goroutines of its own and, for a client
// that is already tracked, Acquire and Release do not allocate.
//
// # Client key
//
// An IPv4 address (including an IPv4-mapped IPv6 address, which is unmapped
// first) is one client. An IPv6 address is grouped by its /64 prefix: a /64
// is the smallest subnet normally assigned to a single host or site (SLAAC,
// privacy addresses and DHCPv6 prefix delegation all hand out at least a
// /64), so a single machine can trivially use millions of distinct addresses
// inside its /64. Keying by full IPv6 address would let one host bypass the
// limits and fill the table. The zone is ignored. The key is two uint64
// words, never a string.
//
// # Rate approximation
//
// The rate limit uses the "sliding window counter": time is cut into fixed
// windows of length Period aligned to multiples of Period on the caller's
// monotonic clock. Each client keeps the count of accepted connections in the
// current window (cur) and the previous one (prev). At time now, with
// elapsed = now - start of current window, the estimated count in the
// sliding window (now-Period, now] is
//
//	est = prev*(Period-elapsed)/Period + cur
//
// computed in integer arithmetic (prev's weight is a 16-bit fixed-point
// fraction rounded up, so rounding errs on the strict side by less than
// 1/65536 of prev). A new connection is
// allowed while est < MaxRate. The estimate assumes the previous window's
// connections were spread uniformly over it. If they were bunched at its end
// the estimate is too low; if bunched at its start, too high. Because cur
// alone can never exceed MaxRate, any true sliding window of length Period
// (which overlaps at most two fixed windows) contains at most 2*MaxRate
// accepted connections in the worst case; for ordinary traffic the error is
// small (measured at well under 1% in published evaluations of the method).
//
// # Rejected attempts do not count toward the rate
//
// Only accepted connections (Result OK) are counted. HAProxy's conn_rate
// counts every attempt, which means a client that keeps retrying faster than
// MaxRate is locked out for as long as it keeps retrying: its rejected
// attempts keep the window full. Counting only accepted connections still
// caps what a client actually gets at MaxRate per Period, while a client
// that backs off (or merely retries at a lower rate) recovers within at most
// one to two periods. The cost of a rejected attempt (an accept and a close)
// is paid either way, so counting it buys no protection.
//
// # Memory bound and fail-open
//
// New bounds the number of tracked clients. When the table is full, a new
// client's attempt is allowed but not tracked (Acquire returns OK with
// tracked == false) and the Untracked counter increases. Failing open is
// deliberate: the table is a fairness/abuse control, and a full table (for
// example during a spoofed-source or wide botnet flood) must not lock every
// new legitimate client out. Clients that are already tracked keep being
// limited. Sweep frees entries of idle clients so the table refills.
package clientlimit

import (
	"encoding/binary"
	"math/bits"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultPeriod is used when Limits.Period is zero or negative.
const DefaultPeriod = time.Second

// numShards is the number of independently locked shards (power of two).
const numShards = 64

// sweepChunk is the number of entry slots Sweep examines per lock hold.
const sweepChunk = 512

// Limits are the per-client limits of one listener.
type Limits struct {
	// MaxConns is the maximum number of concurrent connections per client;
	// 0 means no limit.
	MaxConns int
	// MaxRate is the maximum number of new (accepted) connections per client
	// per Period; 0 means no limit.
	MaxRate int
	// Period is the rate window; DefaultPeriod if <= 0.
	Period time.Duration
}

// Result is the outcome of Acquire.
type Result uint8

const (
	// OK: the connection is allowed.
	OK Result = iota
	// TooMany: the client already has MaxConns concurrent connections.
	TooMany
	// TooFast: the client exceeded MaxRate new connections per Period.
	TooFast
)

func (r Result) String() string {
	switch r {
	case OK:
		return "ok"
	case TooMany:
		return "too many connections"
	case TooFast:
		return "connection rate exceeded"
	}
	return "unknown"
}

type key struct{ hi, lo uint64 }

type entry struct {
	k     key
	win   int64  // start of the current window (multiple of period)
	cur   uint32 // accepted in the current window
	prev  uint32 // accepted in the previous window
	conns int32  // concurrent tracked connections
	live  bool
}

type shard struct {
	mu      sync.Mutex
	idx     map[key]uint32
	entries []entry
	free    []uint32
	_       [64]byte // keep hot mutexes of neighbouring shards on separate cache lines
}

// limits is the immutable snapshot used on the hot path.
type limits struct {
	maxConns int32 // <= 0: unlimited
	maxRate  uint64
	period   int64
}

// Table tracks per-client state for one listener.
type Table struct {
	lim       atomic.Pointer[limits]
	n         atomic.Int64 // tracked clients
	untracked atomic.Uint64
	max       int64
	seed      uint64
	shards    [numShards]shard
}

// New returns a Table enforcing l and tracking at most maxClients clients
// (maxClients <= 0 means 1<<20).
func New(l Limits, maxClients int) *Table {
	if maxClients <= 0 {
		maxClients = 1 << 20
	}
	t := &Table{max: int64(maxClients), seed: rand.Uint64() | 1}
	for i := range t.shards {
		t.shards[i].idx = make(map[key]uint32)
	}
	t.SetLimits(l)
	return t
}

// SetLimits replaces the limits. Concurrent connection counts and rate
// counters are kept; new limits apply to the next Acquire. If Period changes,
// the existing rate counters are reinterpreted in the new windows, which is
// accurate to within one window.
func (t *Table) SetLimits(l Limits) {
	p := int64(l.Period)
	if p <= 0 {
		p = int64(DefaultPeriod)
	}
	nl := &limits{period: p}
	if l.MaxConns > 0 {
		nl.maxConns = int32(min(l.MaxConns, 1<<31-1))
	}
	if l.MaxRate > 0 {
		nl.maxRate = uint64(min(l.MaxRate, 1<<32-1))
	}
	t.lim.Store(nl)
}

// Limits returns the current limits.
func (t *Table) Limits() Limits {
	l := t.lim.Load()
	return Limits{MaxConns: int(l.maxConns), MaxRate: int(l.maxRate), Period: time.Duration(l.period)}
}

// Len returns the number of tracked clients.
func (t *Table) Len() int { return int(t.n.Load()) }

// Untracked returns how many connections were allowed without tracking
// because the table was full.
func (t *Table) Untracked() uint64 { return t.untracked.Load() }

func keyOf(a netip.Addr) (key, bool) {
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is4() {
		b := a.As4()
		// Bit 32 marks IPv4 so it can never equal an IPv6 /64 key (lo == 0).
		return key{lo: 1<<32 | uint64(binary.BigEndian.Uint32(b[:]))}, true
	}
	if a.Is6() {
		b := a.As16()
		return key{hi: binary.BigEndian.Uint64(b[:8])}, true
	}
	return key{}, false
}

func (t *Table) shardOf(k key) *shard {
	x := (k.hi ^ t.seed) * 0x9e3779b97f4a7c15
	x ^= k.lo
	x ^= x >> 31
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 29
	return &t.shards[x>>(64-6)]
}

// roll advances e's windows to the window starting at w.
func (e *entry) roll(w, period int64) {
	switch {
	case w <= e.win:
		// Same window (or the clock/period moved backwards): keep.
	case w-e.win == period:
		e.prev, e.cur, e.win = e.cur, 0, w
	default:
		e.prev, e.cur, e.win = 0, 0, w
	}
}

// overRate reports whether one more connection would exceed maxRate.
func (e *entry) overRate(now, w, period int64, maxRate uint64) bool {
	elapsed := uint64(now - w) // in [0, period)
	hi, lo := bits.Mul64(uint64(period)-elapsed, 1<<16)
	weight, rem := bits.Div64(hi, lo, uint64(period)) // hi < period: no panic
	if rem != 0 {
		weight++ // round up: never allow more than the exact estimate would
	}
	est := uint64(e.prev)*weight + uint64(e.cur)<<16
	return est >= maxRate<<16
}

// Acquire decides whether client a may open a new connection at time now
// (monotonic nanoseconds, from the caller's clock; it must not go
// backwards by more than a Period).
//
// If res is OK and tracked is true, the connection is counted and the caller
// must call Release(a) exactly once when it ends. If res is OK and tracked is
// false (the table was full, or a is not an IP address), the connection is
// allowed but not counted and the caller must not call Release for it.
// For TooMany and TooFast nothing is counted (see the package documentation
// on rejected attempts).
func (t *Table) Acquire(a netip.Addr, now int64) (res Result, tracked bool) {
	k, ok := keyOf(a)
	if !ok {
		return OK, false
	}
	l := t.lim.Load()
	w := now - now%l.period
	if now < 0 && now%l.period != 0 {
		w -= l.period
	}
	s := t.shardOf(k)
	s.mu.Lock()
	i, found := s.idx[k]
	if !found {
		if !t.reserve() {
			s.mu.Unlock()
			t.untracked.Add(1)
			return OK, false
		}
		i = s.insert(k, w)
	}
	e := &s.entries[i]
	e.roll(w, l.period)
	if l.maxConns > 0 && e.conns >= l.maxConns {
		s.mu.Unlock()
		return TooMany, false
	}
	if l.maxRate > 0 && e.overRate(now, w, l.period, l.maxRate) {
		s.mu.Unlock()
		return TooFast, false
	}
	e.conns++
	if e.cur < 1<<32-1 {
		e.cur++
	}
	s.mu.Unlock()
	return OK, true
}

// reserve claims one slot of the global client budget.
func (t *Table) reserve() bool {
	for {
		n := t.n.Load()
		if n >= t.max {
			return false
		}
		if t.n.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (s *shard) insert(k key, w int64) uint32 {
	var i uint32
	if n := len(s.free); n > 0 {
		i = s.free[n-1]
		s.free = s.free[:n-1]
	} else {
		s.entries = append(s.entries, entry{})
		i = uint32(len(s.entries) - 1)
	}
	s.entries[i] = entry{k: k, win: w, live: true}
	s.idx[k] = i
	return i
}

// Release ends one tracked connection of client a (one for which Acquire
// returned OK, true). An entry with live connections is never swept, so the
// entry is always found; unknown clients and a zero count are ignored
// defensively, so the count never goes negative.
func (t *Table) Release(a netip.Addr) {
	k, ok := keyOf(a)
	if !ok {
		return
	}
	s := t.shardOf(k)
	s.mu.Lock()
	if i, found := s.idx[k]; found {
		if e := &s.entries[i]; e.conns > 0 {
			e.conns--
		}
	}
	s.mu.Unlock()
}

// Sweep removes clients that have no connections and whose rate windows
// have expired (they would be allowed anyway and their counters are zero).
// Call it periodically, e.g. every few seconds, from any goroutine. It
// locks one shard at a time for at most sweepChunk entries, so Acquire and
// Release are never blocked for long.
func (t *Table) Sweep(now int64) {
	period := t.lim.Load().period
	for si := range t.shards {
		s := &t.shards[si]
		for start := 0; ; start += sweepChunk {
			s.mu.Lock()
			if start >= len(s.entries) {
				s.mu.Unlock()
				break
			}
			end := min(start+sweepChunk, len(s.entries))
			removed := 0
			for i := start; i < end; i++ {
				e := &s.entries[i]
				// now-win >= 2*period: both cur and prev windows are past.
				if !e.live || e.conns > 0 || now-e.win < 2*period {
					continue
				}
				delete(s.idx, e.k)
				*e = entry{}
				s.free = append(s.free, uint32(i))
				removed++
			}
			s.mu.Unlock()
			if removed > 0 {
				t.n.Add(int64(-removed))
			}
		}
	}
}
