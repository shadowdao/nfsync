package proxy

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// namedEcho answers each connection with its name, then echoes.
func namedEcho(t *testing.T, name string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, name+"\n")
				io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestWithBackendManager(t *testing.T) {
	logs := &logBuf{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	m := backend.NewManager(backend.Options{Log: log})
	defer m.Close()
	p := New(Options{Log: log, Connector: NewConnector(m), DrainTimeout: 100 * time.Millisecond})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		p.Shutdown(ctx)
	}()
	a, b := namedEcho(t, "a"), namedEcho(t, "b")
	port := freePort(t)
	cfg := baseConfig(a.Addr().String(), false, listener("web", port))
	cfg.Proxy.Backends[0].Servers = append(cfg.Proxy.Backends[0].Servers, handoff.Server{Name: "s2", Address: b.Addr().String()})
	cfg.Proxy.Backends[0].Balance = config.BalanceRoundRobin
	cfg.Proxy.Backends[0].HealthCheck = handoff.HealthCheck{Enabled: true, Interval: handoff.Duration(50 * time.Millisecond), Fall: 1, Rise: 1}
	raw, err := handoff.Encode(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := handoff.Decode(raw)
	if _, err := p.Apply(context.Background(), raw, dec, ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	who := func() string {
		c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return "error: " + err.Error()
		}
		return strings.TrimSpace(line)
	}
	seen := map[string]int{}
	for i := 0; i < 10; i++ {
		seen[who()]++
	}
	if seen["a"] != 5 || seen["b"] != 5 {
		t.Fatalf("roundrobin over two servers: %v", seen)
	}
	// Server a goes away: after a failed check every connection goes to b.
	a.Close()
	waitFor(t, func() bool { return strings.Contains(logs.String(), `"event":"proxy_server_state"`) })
	for i := 0; i < 6; i++ {
		if got := who(); got != "b" {
			t.Fatalf("connection %d went to %q", i, got)
		}
	}
}
