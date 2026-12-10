package proxy

import (
	"bufio"
	"context"
	"log/slog"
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
