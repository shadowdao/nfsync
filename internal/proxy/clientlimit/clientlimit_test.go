package clientlimit

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const sec = int64(time.Second)

func mustAcquire(t *testing.T, tb *Table, a netip.Addr, now int64, want Result, wantTracked bool) {
	t.Helper()
	r, tr := tb.Acquire(a, now)
	if r != want || tr != wantTracked {
		t.Fatalf("Acquire(%v, %d) = %v,%v; want %v,%v", a, now, r, tr, want, wantTracked)
	}
}

func TestMaxConns(t *testing.T) {
	tb := New(Limits{MaxConns: 3}, 0)
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	for i := 0; i < 3; i++ {
		mustAcquire(t, tb, a, 0, OK, true)
	}
	mustAcquire(t, tb, a, 0, TooMany, false)
	mustAcquire(t, tb, b, 0, OK, true) // other client unaffected
	tb.Release(a)
	mustAcquire(t, tb, a, 0, OK, true)
	mustAcquire(t, tb, a, 0, TooMany, false)
}

func TestNoLimits(t *testing.T) {
	tb := New(Limits{}, 0)
	a := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < 10000; i++ {
		mustAcquire(t, tb, a, 0, OK, true)
	}
}

func TestIPv6Slash64(t *testing.T) {
	tb := New(Limits{MaxConns: 2}, 0)
	mustAcquire(t, tb, netip.MustParseAddr("2001:db8:1:2::1"), 0, OK, true)
	mustAcquire(t, tb, netip.MustParseAddr("2001:db8:1:2:ffff:ffff:ffff:ffff%eth0"), 0, OK, true)
	mustAcquire(t, tb, netip.MustParseAddr("2001:db8:1:2:abcd::9"), 0, TooMany, false)
	mustAcquire(t, tb, netip.MustParseAddr("2001:db8:1:3::1"), 0, OK, true) // other /64
	if got := tb.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}
	tb.Release(netip.MustParseAddr("2001:db8:1:2:dead::1"))
	mustAcquire(t, tb, netip.MustParseAddr("2001:db8:1:2::77"), 0, OK, true)
}

func TestIPv4Mapped(t *testing.T) {
	tb := New(Limits{MaxConns: 1}, 0)
	mustAcquire(t, tb, netip.MustParseAddr("::ffff:198.51.100.7"), 0, OK, true)
	mustAcquire(t, tb, netip.MustParseAddr("198.51.100.7"), 0, TooMany, false)
	tb.Release(netip.MustParseAddr("198.51.100.7"))
	mustAcquire(t, tb, netip.MustParseAddr("198.51.100.7"), 0, OK, true)
	// IPv4 0.0.0.0 and the IPv6 ::/64 must not collide.
	mustAcquire(t, tb, netip.MustParseAddr("0.0.0.0"), 0, OK, true)
	mustAcquire(t, tb, netip.MustParseAddr("::1"), 0, OK, true)
	if got := tb.Len(); got != 3 {
		t.Fatalf("Len = %d, want 3", got)
	}
}

func TestInvalidAddr(t *testing.T) {
	tb := New(Limits{MaxConns: 1}, 0)
	mustAcquire(t, tb, netip.Addr{}, 0, OK, false)
	mustAcquire(t, tb, netip.Addr{}, 0, OK, false)
	tb.Release(netip.Addr{})
	if tb.Len() != 0 || tb.Untracked() != 0 {
		t.Fatalf("Len=%d Untracked=%d", tb.Len(), tb.Untracked())
	}
}

func TestRateSlidingWindow(t *testing.T) {
	tb := New(Limits{MaxRate: 10, Period: time.Second}, 0)
	a := netip.MustParseAddr("192.0.2.1")
	acq := func(now int64) Result {
		r, tr := tb.Acquire(a, now)
		if r == OK {
			if !tr {
				t.Fatal("untracked")
			}
			tb.Release(a)
		}
		return r
	}
	base := 100 * sec // aligned window start
	for i := 0; i < 10; i++ {
		if r := acq(base + int64(i)); r != OK {
			t.Fatalf("attempt %d: %v", i, r)
		}
	}
	if r := acq(base + sec/2); r != TooFast {
		t.Fatalf("11th in same window: %v", r)
	}
	// Rejected attempts do not count: many rejections then the window slides.
	for i := 0; i < 100; i++ {
		acq(base + sec/2)
	}
	// Next window, 10% elapsed: est = 10*0.9 = 9 -> one more allowed.
	t1 := base + sec + sec/10
	if r := acq(t1); r != OK {
		t.Fatalf("at 1.1s: %v", r)
	}
	if r := acq(t1); r != TooFast { // est = 9 + 1 = 10
		t.Fatalf("at 1.1s second: %v", r)
	}
	// At 1.5s: est = 10*0.5 + 1 = 6 -> 4 more allowed.
	t2 := base + sec + sec/2
	for i := 0; i < 4; i++ {
		if r := acq(t2); r != OK {
			t.Fatalf("at 1.5s #%d: %v", i, r)
		}
	}
	if r := acq(t2); r != TooFast {
		t.Fatalf("at 1.5s fifth: %v", r)
	}
	// Two full windows later the history is gone: all 10 allowed again.
	t3 := base + 3*sec
	for i := 0; i < 10; i++ {
		if r := acq(t3); r != OK {
			t.Fatalf("at 3s #%d: %v", i, r)
		}
	}
	if r := acq(t3); r != TooFast {
		t.Fatalf("at 3s 11th: %v", r)
	}
}

func TestRateBoundOverSlidingWindow(t *testing.T) {
	// Steady hammering: accepted per true sliding window never exceeds 2*MaxRate,
	// and long-run average is close to MaxRate.
	const maxRate = 50
	tb := New(Limits{MaxRate: maxRate, Period: time.Second}, 0)
	a := netip.MustParseAddr("192.0.2.9")
	var accepted []int64
	step := sec / 1000
	end := 20 * sec
	for now := int64(0); now < end; now += step {
		if r, tr := tb.Acquire(a, now); r == OK {
			if !tr {
				t.Fatal("untracked")
			}
			tb.Release(a)
			accepted = append(accepted, now)
		}
	}
	j := 0
	for i := range accepted {
		for accepted[i]-accepted[j] >= sec {
			j++
		}
		if n := i - j + 1; n > 2*maxRate {
			t.Fatalf("window ending %d has %d accepted", accepted[i], n)
		}
	}
	avg := float64(len(accepted)) / 20
	if avg < maxRate*0.9 || avg > maxRate*1.1 {
		t.Fatalf("average rate %.1f/s, want ~%d", avg, maxRate)
	}
}

func TestRateAndConnsTogether(t *testing.T) {
	tb := New(Limits{MaxConns: 2, MaxRate: 3, Period: time.Second}, 0)
	a := netip.MustParseAddr("192.0.2.1")
	mustAcquire(t, tb, a, 0, OK, true)
	mustAcquire(t, tb, a, 0, OK, true)
	mustAcquire(t, tb, a, 0, TooMany, false)
	tb.Release(a)
	mustAcquire(t, tb, a, 0, OK, true)
	tb.Release(a)
	mustAcquire(t, tb, a, 0, TooFast, false)
}

func TestSweep(t *testing.T) {
	tb := New(Limits{MaxRate: 100, Period: time.Second}, 0)
	idle := netip.MustParseAddr("192.0.2.1")
	active := netip.MustParseAddr("192.0.2.2")
	recent := netip.MustParseAddr("2001:db8::1")
	mustAcquire(t, tb, idle, 0, OK, true)
	tb.Release(idle)
	mustAcquire(t, tb, active, 0, OK, true) // stays open
	mustAcquire(t, tb, recent, 0, OK, true)
	tb.Release(recent)

	tb.Sweep(sec) // previous window still matters for everyone
	if tb.Len() != 3 {
		t.Fatalf("Len after early sweep = %d, want 3", tb.Len())
	}
	mustAcquire(t, tb, recent, 2*sec+1, OK, true)
	tb.Release(recent)
	tb.Sweep(2*sec + 5)
	if tb.Len() != 2 {
		t.Fatalf("Len = %d, want 2 (active, recent)", tb.Len())
	}
	tb.Sweep(100 * sec)
	if tb.Len() != 1 {
		t.Fatalf("Len = %d, want 1 (active)", tb.Len())
	}
	tb.Release(active)
	tb.Sweep(100 * sec)
	if tb.Len() != 0 {
		t.Fatalf("Len = %d, want 0", tb.Len())
	}
	// Free slots are reused.
	var total int
	for i := range tb.shards {
		total += len(tb.shards[i].entries)
	}
	for i := 0; i < 3; i++ {
		mustAcquire(t, tb, netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), 0, OK, true)
	}
	tb.Sweep(0) // no-op on active
	if tb.Len() != 3 {
		t.Fatalf("Len = %d", tb.Len())
	}
	var after, free int
	for i := range tb.shards {
		after += len(tb.shards[i].entries)
		free += len(tb.shards[i].free)
	}
	if after-free != 3 || after > total+3 {
		t.Fatalf("slots: before %d, after %d, free %d", total, after, free)
	}
}

func TestSweepManyChunks(t *testing.T) {
	tb := New(Limits{}, 0)
	const n = 100000
	for i := 0; i < n; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		mustAcquire(t, tb, a, 0, OK, true)
		if i%2 == 0 {
			tb.Release(a)
		}
	}
	tb.Sweep(10 * sec)
	if tb.Len() != n/2 {
		t.Fatalf("Len = %d, want %d", tb.Len(), n/2)
	}
}

func TestFullTableFailsOpen(t *testing.T) {
	tb := New(Limits{MaxConns: 1}, 4)
	var addrs []netip.Addr
	for i := 0; i < 4; i++ {
		a := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
		addrs = append(addrs, a)
		mustAcquire(t, tb, a, 0, OK, true)
	}
	newc := netip.MustParseAddr("10.0.0.200")
	// Table full: allowed, untracked, even beyond MaxConns.
	mustAcquire(t, tb, newc, 0, OK, false)
	mustAcquire(t, tb, newc, 0, OK, false)
	if tb.Untracked() != 2 || tb.Len() != 4 {
		t.Fatalf("Untracked=%d Len=%d", tb.Untracked(), tb.Len())
	}
	// Tracked clients are still limited.
	mustAcquire(t, tb, addrs[0], 0, TooMany, false)
	// Free one slot; the new client becomes tracked.
	tb.Release(addrs[3])
	tb.Sweep(10 * sec)
	if tb.Len() != 3 {
		t.Fatalf("Len=%d", tb.Len())
	}
	mustAcquire(t, tb, newc, 10*sec, OK, true)
	mustAcquire(t, tb, newc, 10*sec, TooMany, false)
	// Balanced release: one Release per tracked OK. The untracked ones are
	// not released (the caller saw tracked == false).
	tb.Release(newc)
	for _, a := range addrs[:3] {
		tb.Release(a)
	}
	// Extra Release must not drive counts negative.
	tb.Release(newc)
	tb.Release(netip.MustParseAddr("203.0.113.1"))
	for i := range tb.shards {
		for _, e := range tb.shards[i].entries {
			if e.conns != 0 {
				t.Fatalf("entry %+v has conns %d", e.k, e.conns)
			}
		}
	}
	tb.Sweep(100 * sec)
	if tb.Len() != 0 {
		t.Fatalf("Len=%d after final sweep", tb.Len())
	}
	mustAcquire(t, tb, newc, 100*sec, OK, true)
}

func TestSetLimitsKeepsCounts(t *testing.T) {
	tb := New(Limits{MaxConns: 5}, 0)
	a := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < 4; i++ {
		mustAcquire(t, tb, a, 0, OK, true)
	}
	tb.SetLimits(Limits{MaxConns: 2, MaxRate: 4})
	if l := tb.Limits(); l.MaxConns != 2 || l.MaxRate != 4 || l.Period != DefaultPeriod {
		t.Fatalf("Limits = %+v", l)
	}
	mustAcquire(t, tb, a, 0, TooMany, false)
	tb.Release(a)
	tb.Release(a)
	mustAcquire(t, tb, a, 0, TooMany, false)
	tb.Release(a)
	// 4 accepted in this window already -> rate limit applies.
	mustAcquire(t, tb, a, 0, TooFast, false)
	tb.SetLimits(Limits{})
	mustAcquire(t, tb, a, 0, OK, true)
	mustAcquire(t, tb, a, 0, OK, true)
	mustAcquire(t, tb, a, 0, OK, true)
}

func TestConcurrent(t *testing.T) {
	tb := New(Limits{MaxConns: 8, MaxRate: 1 << 20, Period: time.Second}, 256)
	const workers = 16
	const iters = 20000
	var clock atomic.Int64
	var wg sync.WaitGroup
	var stop atomic.Bool
	sweeperDone := make(chan struct{})
	go func() {
		defer close(sweeperDone)
		for !stop.Load() {
			tb.Sweep(clock.Load())
			tb.SetLimits(Limits{MaxConns: 8, MaxRate: 1 << 20, Period: time.Second})
		}
	}()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var held []netip.Addr
			for i := 0; i < iters; i++ {
				a := netip.AddrFrom4([4]byte{10, 0, byte(w), byte(i % 40)})
				if i%3 == 0 {
					a = netip.AddrFrom16([16]byte{0x20, 0x01, 0xd, 0xb8, byte(i % 7)})
				}
				now := clock.Add(int64(time.Microsecond))
				r, tracked := tb.Acquire(a, now)
				if r == OK && tracked {
					held = append(held, a)
				}
				if len(held) > 5 {
					tb.Release(held[0])
					held = held[1:]
				}
			}
			for _, a := range held {
				tb.Release(a)
			}
		}(w)
	}
	wg.Wait()
	stop.Store(true)
	<-sweeperDone
	for i := range tb.shards {
		for _, e := range tb.shards[i].entries {
			if e.conns != 0 {
				t.Fatalf("leaked conns %d for %+v", e.conns, e.k)
			}
		}
	}
	tb.Sweep(clock.Load() + 10*sec)
	if tb.Len() != 0 {
		t.Fatalf("Len = %d after final sweep", tb.Len())
	}
}

func TestAllocs(t *testing.T) {
	tb := New(Limits{MaxConns: 100, MaxRate: 1000, Period: time.Second}, 0)
	a4 := netip.MustParseAddr("192.0.2.1")
	a6 := netip.MustParseAddr("2001:db8::1")
	tb.Acquire(a4, 0)
	tb.Release(a4)
	tb.Acquire(a6, 0)
	tb.Release(a6)
	var now int64
	n := testing.AllocsPerRun(1000, func() {
		now += int64(time.Millisecond)
		if r, tr := tb.Acquire(a4, now); r == OK && tr {
			tb.Release(a4)
		}
		if r, tr := tb.Acquire(a6, now); r == OK && tr {
			tb.Release(a6)
		}
	})
	if n != 0 {
		t.Fatalf("allocs per Acquire+Release = %v, want 0", n)
	}
}

func BenchmarkAcquireRelease(b *testing.B) {
	tb := New(Limits{MaxConns: 1000, MaxRate: 1 << 30, Period: time.Second}, 1<<20)
	const nClients = 4096
	addrs := make([]netip.Addr, nClients)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	start := time.Now()
	var seq atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seq.Add(7919))
		for pb.Next() {
			a := addrs[i%nClients]
			i++
			if r, tr := tb.Acquire(a, int64(time.Since(start))); r == OK && tr {
				tb.Release(a)
			}
		}
	})
}

func BenchmarkAcquireReleaseSingleClient(b *testing.B) {
	tb := New(Limits{MaxConns: 1 << 20, MaxRate: 1 << 30, Period: time.Second}, 1<<20)
	a := netip.MustParseAddr("192.0.2.1")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var now int64
		for pb.Next() {
			now++
			if r, tr := tb.Acquire(a, now); r == OK && tr {
				tb.Release(a)
			}
		}
	})
}

func ExampleTable() {
	tb := New(Limits{MaxConns: 1}, 1<<20)
	a := netip.MustParseAddr("192.0.2.1")
	r, tracked := tb.Acquire(a, 0)
	fmt.Println(r, tracked)
	r2, _ := tb.Acquire(a, 0)
	fmt.Println(r2)
	if tracked {
		tb.Release(a)
	}
	// Output:
	// ok true
	// too many connections
}
