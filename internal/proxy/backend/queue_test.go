package backend

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// waker counts wake calls.
type waker struct{ n atomic.Int32 }

func (w *waker) fn() func() { return func() { w.n.Add(1) } }

func limited(name string, max int, servers ...string) handoff.Backend {
	b := be(name, "roundrobin", true, servers...)
	for i := range b.Servers {
		b.Servers[i].MaxConnections = max
	}
	return b
}

// open starts a Dialing that connects at once.
func (e *env) open(t *testing.T, backend string) *Dialing {
	t.Helper()
	d := e.m.StartConnect(backend, netip.Addr{})
	if _, _, r := d.Next(); r != PickOK {
		t.Fatalf("Next = %v, want PickOK", r)
	}
	d.Connected()
	return d
}

// queued starts a Dialing that must queue.
func (e *env) queued(t *testing.T, backend string, w *waker) *Dialing {
	t.Helper()
	d := e.m.StartConnect(backend, netip.Addr{})
	_, timeout, r := d.Next()
	if r != PickFull || timeout != e.m.QueueTimeout() {
		t.Fatalf("Next = %v (%v), want PickFull", r, timeout)
	}
	if !d.Wait(w.fn()) {
		t.Fatal("Wait did not queue")
	}
	return d
}

func TestQueueFIFOAndGrant(t *testing.T) {
	e := newEnv(t)
	e.update(limited("b", 1, "10.0.0.1:80"))
	s := e.server(t, "b", "s1")
	d1 := e.open(t, "b")
	var w2, w3, w4 waker
	d2 := e.queued(t, "b", &w2)
	d3 := e.queued(t, "b", &w3)
	if st := e.m.Status()[0]; st.Queued != 2 || e.met.get(e.met.queued, "b") != 2 {
		t.Fatalf("queued status %d metric %d", st.Queued, e.met.get(e.met.queued, "b"))
	}
	// Release hands the slot to the head waiter: active stays 1.
	d1.Release()
	if w2.n.Load() != 1 || w3.n.Load() != 0 || s.active.Load() != 1 {
		t.Fatalf("wakes %d %d active %d", w2.n.Load(), w3.n.Load(), s.active.Load())
	}
	ap, _, r := d2.Next()
	if r != PickOK || ap.String() != "10.0.0.1:80" || d2.Info().Attempts != 1 || s.active.Load() != 1 {
		t.Fatalf("granted Next: %v %v %+v active %d", ap, r, d2.Info(), s.active.Load())
	}
	d2.Connected()

	// A new arrival does not overtake d3, even when a slot is free (simulated here by dropping
	// the count without dispatching).
	s.active.Add(-1)
	d4 := e.m.StartConnect("b", netip.Addr{})
	if _, _, r := d4.Next(); r != PickFull {
		t.Fatalf("arrival overtook the queue: %v", r)
	}
	// Its Wait dispatches the free slot to d3, and d4 queues.
	if !d4.Wait(w4.fn()) || w3.n.Load() != 1 {
		t.Fatalf("Wait: d3 woken %d", w3.n.Load())
	}
	if _, _, r := d3.Next(); r != PickOK {
		t.Fatalf("d3: %v", r)
	}
	d3.Connected()
	// d2's count was dropped by the simulation: d2 is not released below.

	// Failed attempts pass the slot on too.
	d3.Failed("", refused)
	if w4.n.Load() != 1 {
		t.Fatal("failed attempt did not pass its slot on")
	}
	if _, _, r := d4.Next(); r != PickOK {
		t.Fatalf("d4: %v", r)
	}
	d4.Connected()
	d4.Release()
	d3.Release()
	if s.active.Load() != 0 || e.m.Status()[0].Queued != 0 || e.met.get(e.met.queued, "b") != 0 {
		t.Fatalf("leak: active %d", s.active.Load())
	}
}

func TestQueueCancel(t *testing.T) {
	e := newEnv(t)
	e.update(limited("b", 1, "10.0.0.1:80"))
	s := e.server(t, "b", "s1")
	d1 := e.open(t, "b")
	var w2, w3 waker
	d2 := e.queued(t, "b", &w2)
	d2.Cancel()
	d2.Cancel() // idempotent
	d1.Release()
	if w2.n.Load() != 0 || s.active.Load() != 0 {
		t.Fatal("cancelled waiter woken or slot kept")
	}

	// Cancel after the grant passes the slot on.
	d1 = e.open(t, "b")
	d2 = e.queued(t, "b", &w2)
	d3 := e.queued(t, "b", &w3)
	d1.Release()
	if w2.n.Load() != 1 {
		t.Fatal("d2 not granted")
	}
	d2.Cancel()
	if w3.n.Load() != 1 || s.active.Load() != 1 {
		t.Fatalf("grant not passed on: %d active %d", w3.n.Load(), s.active.Load())
	}
	// Release of a queued (or granted) Dialing cancels.
	d3.Release()
	if s.active.Load() != 0 {
		t.Fatalf("active %d", s.active.Load())
	}
	// Cancel on a Dialing that never queued is a no-op.
	d4 := e.m.StartConnect("b", netip.Addr{})
	d4.Cancel()
	d4.Release()
	// QueueTimedOut counts and sets Err.
	d1 = e.open(t, "b")
	var w5 waker
	d5 := e.queued(t, "b", &w5)
	d5.QueueTimedOut()
	if !errors.Is(d5.Err(), ErrQueueTimeout) || !errors.Is(d5.Err(), ErrNoServer) || e.met.get(e.met.qtimeouts, "b") != 1 {
		t.Fatalf("Err %v", d5.Err())
	}
	d1.Release()
	if w5.n.Load() != 0 || s.active.Load() != 0 {
		t.Fatal("timed-out waiter woken")
	}
}

func TestQueueWaitRace(t *testing.T) {
	// A slot freed between Next (PickFull) and Wait: Wait returns false without waking.
	e := newEnv(t)
	e.update(limited("b", 1, "10.0.0.1:80"))
	d1 := e.open(t, "b")
	d2 := e.m.StartConnect("b", netip.Addr{})
	if _, _, r := d2.Next(); r != PickFull {
		t.Fatal(r)
	}
	d1.Release()
	var w waker
	if d2.Wait(w.fn()) || w.n.Load() != 0 {
		t.Fatal("Wait queued although a slot was free")
	}
	if _, _, r := d2.Next(); r != PickOK || e.server(t, "b", "s1").active.Load() != 1 {
		t.Fatalf("Next after Wait false: %v", r)
	}
	d2.Release()
}

func TestQueueUpdate(t *testing.T) {
	e := newEnv(t)
	e.update(limited("b", 1, "10.0.0.1:80"), limited("c", 1, "10.0.1.1:80"))
	old := e.server(t, "b", "s1")
	d1 := e.open(t, "b")
	var w2, w3 waker
	d2 := e.queued(t, "b", &w2)
	d3 := e.queued(t, "b", &w3)

	// An Update that changes nothing relevant keeps the waiters in place.
	e.update(limited("b", 1, "10.0.0.1:80"), limited("c", 1, "10.0.1.1:80"))
	if w2.n.Load()+w3.n.Load() != 0 || e.m.Status()[0].Queued != 2 {
		t.Fatal("unrelated Update disturbed the queue")
	}
	// The server is replaced by another one: the waiters get the new server's slot (one) in
	// order, never the removed server.
	e.update(limited("b", 1, "10.0.0.9:80"), limited("c", 1, "10.0.1.1:80"))
	if w2.n.Load() != 1 || w3.n.Load() != 0 {
		t.Fatalf("wakes %d %d", w2.n.Load(), w3.n.Load())
	}
	if ap, _, r := d2.Next(); r != PickOK || ap.String() != "10.0.0.9:80" {
		t.Fatalf("d2: %v %v", ap, r)
	}
	d2.Connected()
	// Releasing on the removed server does not grant its slot.
	d1.Release()
	if w3.n.Load() != 0 || old.active.Load() != 0 {
		t.Fatal("removed server's slot granted")
	}
	// Raising max_connections grants.
	e.update(limited("b", 2, "10.0.0.9:80"), limited("c", 1, "10.0.1.1:80"))
	if w3.n.Load() != 1 {
		t.Fatal("raised limit did not grant")
	}
	if ap, _, r := d3.Next(); r != PickOK || ap.String() != "10.0.0.9:80" {
		t.Fatalf("d3: %v %v", ap, r)
	}
	d3.Connected()
	d2.Release()
	d3.Release()
	if a := e.server(t, "b", "s1").active.Load(); a != 0 {
		t.Fatalf("active %d", a)
	}
}

func TestQueueBackendGone(t *testing.T) {
	e := newEnv(t)
	e.update(limited("b", 1, "10.0.0.1:80"), limited("c", 1, "10.0.1.1:80"))
	d1 := e.open(t, "c")
	var w waker
	d2 := e.queued(t, "c", &w)
	e.update(limited("b", 1, "10.0.0.1:80"))
	if w.n.Load() != 1 || e.met.get(e.met.queued, "c") != 0 {
		t.Fatal("waiter of a removed backend not woken")
	}
	if _, _, r := d2.Next(); r != PickNone || !errors.Is(d2.Err(), ErrNoServer) {
		t.Fatalf("Next %v %v", r, d2.Err())
	}
	d1.Release()
	d2.Release()

	// The only server goes down or drains: waiters are woken and fail fast.
	d1 = e.open(t, "b")
	var w3, w4 waker
	d3 := e.queued(t, "b", &w3)
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	e.check(t, e.server(t, "b", "s1"))
	if w3.n.Load() != 1 {
		t.Fatal("down server did not wake the waiter")
	}
	if _, _, r := d3.Next(); r != PickNone {
		t.Fatalf("Next %v", r)
	}
	e.net.set(func() { delete(e.net.dialErr, "10.0.0.1:80") })
	e.check(t, e.server(t, "b", "s1"))
	e.check(t, e.server(t, "b", "s1"))
	d4 := e.queued(t, "b", &w4)
	_ = e.m.SetDrain("b", "s1", true)
	if w4.n.Load() != 1 {
		t.Fatal("drain did not wake the waiter")
	}
	if _, _, r := d4.Next(); r != PickNone {
		t.Fatalf("Next %v", r)
	}
	d1.Release()
	if a := e.server(t, "b", "s1").active.Load(); a != 0 {
		t.Fatalf("active %d", a)
	}
}

func TestConnectQueue(t *testing.T) {
	e := newEnv(t)
	tm := timeouts
	tm.Queue = handoff.Duration(50 * time.Millisecond)
	e.m.Update([]handoff.Backend{limited("b", 1, "10.0.0.1:80")}, tm, time.Minute)
	if e.m.QueueTimeout() != 50*time.Millisecond {
		t.Fatal(e.m.QueueTimeout())
	}
	_, rel := e.connect(t, "b", netip.Addr{})
	start := time.Now()
	_, _, _, err := e.m.Connect(context.Background(), "b", netip.Addr{}, nil)
	if !errors.Is(err, ErrQueueTimeout) || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	if e.met.get(e.met.qtimeouts, "b") != 1 {
		t.Fatal("queue timeout not counted")
	}
	// Cancelled while queued.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, _, _, err := e.m.Connect(ctx, "b", netip.Addr{}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx: %v", err)
	}
	// Released while queued: the waiter connects.
	e.m.Update([]handoff.Backend{limited("b", 1, "10.0.0.1:80")}, timeouts, time.Minute) // default 5s queue
	done := make(chan error, 1)
	go func() {
		c, si, rel2, err := e.m.Connect(context.Background(), "b", netip.Addr{}, nil)
		if err == nil {
			c.Close()
			if si.Name != "s1" {
				err = errors.New(si.Name)
			}
			rel2()
		}
		done <- err
	}()
	for e.m.Status()[0].Queued == 0 {
		time.Sleep(time.Millisecond)
	}
	rel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued Connect not served")
	}
	if a := e.server(t, "b", "s1").active.Load(); a != 0 {
		t.Fatalf("active %d", a)
	}
}

// TestQueueConcurrent hammers Connect against small limits (run with -race): no server ever
// exceeds its limit, everyone is served, nothing leaks.
func TestQueueConcurrent(t *testing.T) {
	f := newFakeNet()
	var mu sync.Mutex
	cur := map[string]int{}
	peak := map[string]int{}
	m := NewManager(Options{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		cur[addr]++
		peak[addr] = max(peak[addr], cur[addr])
		mu.Unlock()
		return f.Dial(ctx, network, addr)
	}, Resolve: f.Resolve})
	m.noLoops = true
	defer m.Close()
	bs := []handoff.Backend{limited("b", 2, "10.0.0.1:80", "10.0.0.2:80")}
	bs[0].Balance = "leastconn"
	tm := timeouts
	tm.Queue = handoff.Duration(10 * time.Second)
	m.Update(bs, tm, time.Minute)
	var wg sync.WaitGroup
	var fails atomic.Int32
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				c, si, rel, err := m.Connect(context.Background(), "b", netip.AddrFrom4([4]byte{192, 0, 2, byte(g)}), nil)
				if err != nil {
					fails.Add(1)
					continue
				}
				c.Close()
				if i%7 == 0 {
					time.Sleep(10 * time.Microsecond)
				}
				mu.Lock()
				cur[si.Addr.String()]--
				mu.Unlock()
				rel()
			}
		}()
	}
	// Concurrent Updates and drains keep the queue consistent.
	stop := make(chan struct{})
	var uw sync.WaitGroup
	uw.Add(1)
	go func() {
		defer uw.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			m.Update(bs, tm, time.Minute)
			_ = m.SetDrain("b", "s2", i%2 == 0)
			_ = m.Status()
			time.Sleep(200 * time.Microsecond)
		}
	}()
	wg.Wait()
	close(stop)
	uw.Wait()
	if fails.Load() != 0 {
		t.Fatalf("%d connects failed", fails.Load())
	}
	for a, p := range peak {
		if p > 2 {
			t.Fatalf("%s peaked at %d connections (limit 2)", a, p)
		}
	}
	st := m.Status()[0]
	if st.Queued != 0 || st.Servers[0].Active != 0 || st.Servers[1].Active != 0 {
		t.Fatalf("leak: %+v", st)
	}
}

func TestDialingAllocs(t *testing.T) {
	for _, balance := range []string{"roundrobin", "leastconn", "source"} {
		m := NewManager(Options{})
		m.noLoops = true
		b := limited("b", 1000, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80")
		b.Balance = balance
		b.SlowStart = handoff.Duration(time.Minute)
		b.Servers[1].Weight = intp(5)
		m.Update([]handoff.Backend{b}, timeouts, time.Minute)
		var d Dialing
		client := netip.MustParseAddr("192.0.2.1")
		n := testing.AllocsPerRun(1000, func() {
			m.Begin(&d, "b", client)
			if _, _, r := d.Next(); r != PickOK {
				t.Fatal(r)
			}
			d.Connected()
			d.Release()
		})
		m.Close()
		if n != 0 {
			t.Errorf("%s: %v allocations per connection", balance, n)
		}
	}
}

func BenchmarkDialing(b *testing.B) {
	m := NewManager(Options{})
	m.noLoops = true
	defer m.Close()
	m.Update([]handoff.Backend{limited("b", 0, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80")}, timeouts, time.Minute)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var d Dialing
		for pb.Next() {
			m.Begin(&d, "b", netip.Addr{})
			d.Next()
			d.Connected()
			d.Release()
		}
	})
}
