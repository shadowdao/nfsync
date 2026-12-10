package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// Sockets a loop accepts get the client keepalive and TCP_NODELAY, from
// the listener (prepareListener) or, failing that, one by one.
func TestLoopKeepAliveAndNoDelay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare bool
		want    int32
	}{
		{"prepared listener", true, kaInherited},
		{"bare listener", false, kaPerConn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lc := net.ListenConfig{KeepAlive: -1}
			ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			if tc.prepare {
				prepareListener(ln)
			}
			lfd, ok := takeFD(ln)
			if !ok {
				t.Fatal("no descriptor")
			}
			defer syscall.Close(lfd)
			if err := syscall.SetNonblock(lfd, false); err != nil {
				t.Fatal(err)
			}
			s := &socket{fd: lfd}
			for i := range 2 {
				cl, err := net.Dial("tcp4", addr)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				fd, _, err := syscall.Accept4(lfd, syscall.SOCK_CLOEXEC)
				if err != nil {
					t.Fatal(err)
				}
				defer syscall.Close(fd)
				s.keepAliveFD(fd)
				if got := s.ka.Load(); got != tc.want {
					t.Fatalf("conn %d: ka = %d, want %d", i, got, tc.want)
				}
				for _, o := range []struct {
					lvl, opt, want int
					name           string
				}{
					{syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1, "SO_KEEPALIVE"},
					{syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, kaIdle, "TCP_KEEPIDLE"},
					{syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, kaInterval, "TCP_KEEPINTVL"},
					{syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, kaCount, "TCP_KEEPCNT"},
					{syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1, "TCP_NODELAY"},
				} {
					if v, err := syscall.GetsockoptInt(fd, o.lvl, o.opt); err != nil || v != o.want {
						t.Errorf("conn %d: %s = %d (%v), want %d", i, o.name, v, err, o.want)
					}
				}
			}
		})
	}
}

// managerProxy is a Proxy over a real backend.Manager (the loops dial for
// it) serving cfg.
func managerProxy(t *testing.T, cfg *handoff.Config) (*logBuf, *Proxy) {
	t.Helper()
	logs := &logBuf{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	m := backend.NewManager(backend.Options{Log: log})
	t.Cleanup(m.Close)
	p := New(Options{Log: log, Connector: NewConnector(m), DrainTimeout: 100 * time.Millisecond})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		p.Shutdown(ctx)
	})
	raw, err := handoff.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := handoff.Decode(raw)
	if _, err := p.Apply(context.Background(), raw, dec, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	return logs, p
}

// A refused attempt moves on to the next server; when every attempt
// fails the client is closed and the connection logged as connect_failed.
func TestConnectRetries(t *testing.T) {
	refused := "127.0.0.1:" + itoa(freePort(t))
	b := namedEcho(t, "b")
	port := freePort(t)
	cfg := baseConfig(refused, false, listener("web", port))
	cfg.Proxy.Backends[0].Servers = append(cfg.Proxy.Backends[0].Servers, handoff.Server{Name: "s2", Address: b.Addr().String()})
	cfg.Proxy.Backends = append(cfg.Proxy.Backends, handoff.Backend{Name: "dead", Balance: cfg.Proxy.Backends[0].Balance,
		Servers: []handoff.Server{{Name: "d1", Address: refused}}, HealthCheck: cfg.Proxy.Backends[0].HealthCheck})
	dead := listener("dead", freePort(t))
	dead.Backend = "dead"
	cfg.Proxy.Listeners = append(cfg.Proxy.Listeners, dead)
	logs, p := managerProxy(t, cfg)
	if proxyEngine == engineEvloop && p.ev == nil {
		t.Fatal("event loops not in use")
	}
	for i := range 4 {
		c := dial(t, port, nil)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "b" {
			t.Fatalf("connection %d: %q, %v", i, line, err)
		}
	}
	c := dial(t, dead.Port, nil)
	if !closed(c, 2*time.Second) {
		t.Fatal("client of a dead backend not closed")
	}
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), `"verdict":"connect_failed"`) &&
			strings.Contains(logs.String(), "3 connect attempts failed")
	})
}

// A server that accepts but never answers within the idle timeout is
// closed with idle_timeout; data in flight keeps a connection open.
func TestLoopIdleTimeout(t *testing.T) {
	e := newEcho(t, false)
	port := freePort(t)
	cfg := baseConfig(e.addr(), false, listener("web", port))
	cfg.Proxy.Timeouts.Client = handoff.Duration(300 * time.Millisecond)
	logs, _ := managerProxy(t, cfg)
	c := dial(t, port, nil)
	for range 5 { // 5 x 100 ms of activity: longer than the timeout
		if err := roundTrip(t, c, "ping"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !closed(c, 2*time.Second) {
		t.Fatal("idle connection not closed")
	}
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"close":"idle_timeout"`) })
}

// BenchmarkConnection measures one proxied connection end to end (connect,
// 64-byte echo, close), for CPU and allocation profiles of the data path.
func BenchmarkConnection(b *testing.B) {
	e := newEcho(&testing.T{}, false)
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	cfg := baseConfig(e.addr(), false, listener("web", port))
	_, _ = managerProxy(&testing.T{}, cfg)
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	msg := make([]byte, 64)
	buf := make([]byte, 64)
	b.ReportAllocs()
	for b.Loop() {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			b.Fatal(err)
		}
		c.Write(msg)
		if _, err := io.ReadFull(c, buf); err != nil {
			b.Fatal(err)
		}
		c.Close()
	}
}

// The timer heap pops in deadline order and removes from any position.
func TestTimerHeap(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var h timerHeap
	live := map[*loopConn]bool{}
	for i := 0; i < 5000; i++ {
		switch op := rng.IntN(4); {
		case op < 2:
			ec := &loopConn{hidx: -1, sched: rng.Int64N(1000)}
			h.push(ec)
			live[ec] = true
		case op == 2 && len(h) > 0:
			ec := h[rng.IntN(len(h))]
			h.remove(ec)
			delete(live, ec)
		case op == 3 && len(h) > 0:
			ec := h[rng.IntN(len(h))]
			ec.sched -= rng.Int64N(100)
			h.up(ec.hidx)
		}
		for j, ec := range h {
			if ec.hidx != j || (j > 0 && h[(j-1)/2].sched > ec.sched) {
				t.Fatalf("step %d: heap invariant broken at %d", i, j)
			}
		}
	}
	if len(h) != len(live) {
		t.Fatalf("%d in heap, %d live", len(h), len(live))
	}
	prev := int64(-1 << 62)
	for len(h) > 0 {
		ec := h[0]
		h.remove(ec)
		if ec.sched < prev || ec.hidx != -1 {
			t.Fatal("not popped in order")
		}
		prev = ec.sched
	}
}

// blockingWriter blocks every write until release is closed.
type blockingWriter struct{ release chan struct{} }

func (w blockingWriter) Write(p []byte) (int, error) { <-w.release; return len(p), nil }

// A log destination that stops accepting writes does not stop the event
// loops: connection events queue, then are dropped and counted.
func TestBlockedLogDoesNotStallLoops(t *testing.T) {
	if proxyEngine != engineEvloop {
		t.Skip("event-loop engine only")
	}
	e := newEcho(t, false)
	port := freePort(t)
	w := blockingWriter{release: make(chan struct{})}
	m := backend.NewManager(backend.Options{})
	t.Cleanup(m.Close)
	p := New(Options{Log: slog.New(slog.NewJSONHandler(w, nil)), Connector: NewConnector(m), DrainTimeout: 100 * time.Millisecond})
	t.Cleanup(func() {
		close(w.release)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		p.Shutdown(ctx)
	})
	cfg := baseConfig(e.addr(), false, listener("web", port))
	raw, _ := handoff.Encode(cfg)
	dec, _ := handoff.Decode(raw)
	go func() { _, _ = p.Apply(context.Background(), raw, dec, ApplyOptions{}) }() // logs "applied": blocks
	waitFor(t, func() bool { return p.Hash() != "" })
	for i := range logQueueLen + 200 {
		c := dial(t, port, nil)
		if err := roundTrip(t, c, "x"); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		c.Close()
	}
	waitFor(t, func() bool { return p.EventsSuppressed() > 0 })
}
