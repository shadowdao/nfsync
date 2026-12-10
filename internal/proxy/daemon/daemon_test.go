package daemon

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) != "" && os.Getenv(EnvUpgrade) != "" {
		runChild()
	}
	handoff.TrustedUIDs = append(handoff.TrustedUIDs, uint32(os.Getuid()))
	os.Exit(m.Run())
}

func echo(t *testing.T) string {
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
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func cfg(backendAddr string, port int, version int64) *handoff.Config {
	return &handoff.Config{
		Format: handoff.Format, ManifestVersion: version, ManifestSHA256: strings.Repeat("1", 64),
		Local: handoff.Local{Revocation: true, LogConnections: handoff.LogAll, LogRate: 100},
		Proxy: handoff.Proxy{
			Listeners: []handoff.Listener{{Name: "web", Address: "127.0.0.1", Port: port, Backend: "be",
				Allow: []string{"lo"}, MaxStaleness: handoff.Duration(time.Hour), OnFailure: config.FailClosed, DropEstablished: true}},
			Backends: []handoff.Backend{{Name: "be", Balance: config.BalanceRoundRobin,
				Servers:     []handoff.Server{{Name: "s1", Address: backendAddr}},
				HealthCheck: handoff.HealthCheck{Interval: handoff.Duration(time.Second), Fall: 3, Rise: 2}}},
			Timeouts: handoff.Timeouts{Connect: handoff.Duration(time.Second), Client: handoff.Duration(time.Minute),
				Server: handoff.Duration(time.Minute), ProxyHeader: handoff.Duration(time.Second)},
			ResolveInterval: handoff.Duration(30 * time.Second),
		},
		Lists: map[string]handoff.List{"lo": handoff.ListFrom(listsOf("127.0.0.0/8"))},
	}
}

func waitStatus(t *testing.T, dir string, ok func(handoff.Status) bool) handoff.Status {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s, err := handoff.ReadStatus(dir)
		if err == nil && ok(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("status not reached; last %+v, %v", s, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func echoes(port int) bool {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(c, "ping"); err != nil {
		return false
	}
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	return err == nil && string(buf) == "ping"
}

func TestDaemon(t *testing.T) {
	handoffDir := t.TempDir()
	statusDir := t.TempDir()
	os.Chmod(handoffDir, 0o750)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := backend.NewManager(backend.Options{Log: log})
	defer m.Close()
	var nowNs atomic.Int64
	nowNs.Store(time.Now().UnixNano())
	clock := func() time.Time { return time.Unix(0, nowNs.Load()) }
	now := clock()
	p := proxy.New(proxy.Options{Log: log, Connector: proxy.NewConnector(m), Now: func() time.Time { return clock() },
		DrainTimeout: 200 * time.Millisecond})
	d := New(Options{HandoffDir: handoffDir, StatusDir: statusDir, DrainTimeout: 200 * time.Millisecond, Version: "test",
		Log: log, Proxy: p, Backends: m, PollInterval: 50 * time.Millisecond, HeartbeatInterval: 50 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()

	// No config: heartbeat only, not healthy.
	s := waitStatus(t, statusDir, func(s handoff.Status) bool { return !s.HeartbeatAt.IsZero() })
	if s.Result != "" || s.ConfigHash != "" {
		t.Fatalf("status before a config: %+v", s)
	}
	if ok, _ := d.Healthy(); ok {
		t.Fatal("healthy without a config")
	}

	// A config arrives.
	port := freePort(t)
	be := echo(t)
	raw, err := handoff.Encode(cfg(be, port, 1))
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := handoff.EncodeFreshness(handoff.Freshness{StalenessReference: now, WrittenAt: now})
	if err := handoff.WriteFile(handoffDir, handoff.FreshnessFile, fresh, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := handoff.WriteFile(handoffDir, handoff.ConfigFile, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	s = waitStatus(t, statusDir, func(s handoff.Status) bool { return s.ConfigHash == handoff.Hash(raw) })
	if s.Result != handoff.ResultApplied || len(s.Listeners) != 1 || !s.Listeners[0].Bound {
		t.Fatalf("not applied: %+v", s)
	}
	if ok, why := d.Healthy(); !ok {
		t.Fatalf("not healthy: %s", why)
	}
	if !echoes(port) {
		t.Fatal("not proxying")
	}

	// A bad config is rejected; the previous one stays in service.
	if err := handoff.WriteFile(handoffDir, handoff.ConfigFile, []byte(`{"format":1}`), 0o640); err != nil {
		t.Fatal(err)
	}
	s = waitStatus(t, statusDir, func(s handoff.Status) bool { return s.Result == handoff.ResultRejected })
	if s.ConfigHash != handoff.Hash([]byte(`{"format":1}`)) || s.Error == "" {
		t.Fatalf("rejection: %+v", s)
	}
	if !echoes(port) || p.Hash() != handoff.Hash(raw) {
		t.Fatal("previous config not kept")
	}

	// A config whose listener cannot bind is rejected too.
	busy, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer busy.Close()
	raw2, _ := handoff.Encode(cfg(be, busy.Addr().(*net.TCPAddr).Port, 2))
	handoff.WriteFile(handoffDir, handoff.ConfigFile, raw2, 0o640)
	s = waitStatus(t, statusDir, func(s handoff.Status) bool { return s.ConfigHash == handoff.Hash(raw2) })
	if s.Result != handoff.ResultRejected || len(s.Listeners) != 1 || s.Listeners[0].Bound {
		t.Fatalf("bind failure: %+v", s)
	}

	// Back to the good config, then staleness: freshness stops, time passes.
	handoff.WriteFile(handoffDir, handoff.ConfigFile, raw, 0o640)
	waitStatus(t, statusDir, func(s handoff.Status) bool {
		return s.ConfigHash == handoff.Hash(raw) && s.Result == handoff.ResultApplied
	})
	now = now.Add(2 * time.Hour)
	nowNs.Store(now.UnixNano())
	deadline := time.Now().Add(3 * time.Second)
	for p.States()["web"] != proxy.StateFailedClosed {
		if time.Now().After(deadline) {
			t.Fatalf("state %v", p.States())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if echoes(port) {
		t.Fatal("served while failed closed")
	}
	// Fresh again.
	fresh, _ = handoff.EncodeFreshness(handoff.Freshness{StalenessReference: now, WrittenAt: now})
	handoff.WriteFile(handoffDir, handoff.FreshnessFile, fresh, 0o640)
	deadline = time.Now().Add(3 * time.Second)
	for p.States()["web"] != proxy.StateEnforcing {
		if time.Now().After(deadline) {
			t.Fatalf("not recovered: %v", p.States())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !echoes(port) {
		t.Fatal("not serving after recovery")
	}
	doc := d.Status().(StatusDoc)
	if doc.Config == nil || doc.Config.ManifestVersion != 1 || len(doc.Listeners) != 1 || doc.Listeners[0].State != proxy.StateEnforcing {
		t.Fatalf("status doc %+v", doc)
	}

	cancel()
	<-done
	sctx, scancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer scancel()
	d.Shutdown(sctx)
	if ok, _ := d.Healthy(); ok {
		t.Fatal("healthy after shutdown")
	}
	if echoes(port) {
		t.Fatal("serving after shutdown")
	}
}

func listsOf(prefixes ...string) lists.List {
	var ps []netip.Prefix
	for _, s := range prefixes {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return lists.Normalize(ps)
}
