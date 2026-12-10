package proxy

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// serveOnce runs handler for the first connection to a new backend.
func serveOnce(t *testing.T, handler func(c *net.TCPConn)) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		handler(c.(*net.TCPConn))
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return ln.Addr().String()
}

// A slow trickle in one direction keeps the connection open past the idle
// timeout, although the other direction is idle the whole time.
func TestTrickleKeepsConnection(t *testing.T) {
	h := newHarness(t)
	stop := make(chan struct{})
	addr := serveOnce(t, func(c *net.TCPConn) {
		tk := time.NewTicker(100 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				if _, err := c.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	})
	port := freePort(t)
	cfg := baseConfig(addr, false, listener("a", port))
	cfg.Proxy.Timeouts.Client = handoff.Duration(300 * time.Millisecond)
	cfg.Proxy.Timeouts.Server = handoff.Duration(300 * time.Millisecond)
	if err := h.apply(cfg, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	n, err := io.ReadFull(c, make([]byte, 10)) // 1s of trickle, over 3 timeouts
	if err != nil {
		t.Fatalf("closed during the trickle after %d bytes: %v", n, err)
	}
	close(stop)
	if !closed(c, 2*time.Second) {
		t.Fatal("not closed once both directions were idle")
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"close":"idle_timeout"`) })
}

// Large transfers in both directions at once arrive intact: data left in
// the socket after a full buffer is found by the next wait.
func TestLargeTransfer(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("a", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	want := make([]byte, 8<<20+123)
	rand.Read(want)
	go func() {
		c.Write(want)
		c.CloseWrite()
	}()
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d (or different content)", len(got), len(want))
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"bytes_in":8388731`) })
}

// A reset by the server reaches a client that is not sending anything
// (its direction is waiting in the handler's own goroutine).
func TestServerResetReachesIdleClient(t *testing.T) {
	h := newHarness(t)
	addr := serveOnce(t, func(c *net.TCPConn) {
		time.Sleep(200 * time.Millisecond)
		c.SetLinger(0)
		c.Close()
	})
	port := freePort(t)
	if err := h.apply(baseConfig(addr, false, listener("a", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	c := dial(t, port, nil)
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 1))
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("want a reset, got %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("reset took %v", d)
	}
	waitFor(t, func() bool { return strings.Contains(h.logs.String(), `"close":"server_rst"`) })
}

// Data followed at once by a FIN: a read returns the data and stops at the
// FIN, so the copy must read again instead of waiting for a wakeup that the
// FIN already used. Repeated, because the FIN does not always arrive in the
// same batch as the data.
func TestDataThenFinTogether(t *testing.T) {
	h := newHarness(t)
	e := newEcho(t, false)
	port := freePort(t)
	if err := h.apply(baseConfig(e.addr(), false, listener("web", port)), ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		c := dial(t, port, nil)
		msg := strings.Repeat("y", 1+i*97%5000)
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		c.CloseWrite()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		got, err := io.ReadAll(c)
		c.Close()
		if err != nil || string(got) != msg {
			t.Fatalf("conn %d: read %d of %d bytes, err %v", i, len(got), len(msg), err)
		}
	}
}
