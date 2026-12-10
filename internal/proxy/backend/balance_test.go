package backend

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

func intp(n int) *int { return &n }

// wbe is be() with weights (nil entries: default).
func wbe(name, balance string, weights []*int, servers ...string) handoff.Backend {
	b := be(name, balance, true, servers...)
	for i := range b.Servers {
		b.Servers[i].Weight = weights[i]
	}
	return b
}

func TestWeightedRoundRobin(t *testing.T) {
	e := newEnv(t)
	e.update(wbe("b", "roundrobin", []*int{intp(5), nil, intp(1), intp(0)}, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"))
	var seq string
	counts := map[string]int{}
	for i := range 700 {
		si, rel := e.connect(t, "b", netip.Addr{})
		rel()
		counts[si.Name]++
		if i < 7 {
			seq += si.Name[1:]
		}
	}
	// nginx's smooth sequence for 5,1,1: a a b a c a a.
	if seq != "1121311" {
		t.Fatalf("sequence %s", seq)
	}
	if counts["s1"] != 500 || counts["s2"] != 100 || counts["s3"] != 100 || counts["s4"] != 0 {
		t.Fatalf("counts %v", counts)
	}
	if st := e.m.Status()[0].Servers[3]; st.Eligible || st.Weight != 0 || !st.Up {
		t.Fatalf("weight 0: %+v", st)
	}
}

func TestWeightedLeastConn(t *testing.T) {
	e := newEnv(t)
	e.update(wbe("b", "leastconn", []*int{intp(1), intp(3)}, "10.0.0.1:80", "10.0.0.2:80"))
	counts := map[string]int{}
	for range 40 {
		si, _ := e.connect(t, "b", netip.Addr{}) // held
		counts[si.Name]++
	}
	if counts["s1"] != 10 || counts["s2"] != 30 {
		t.Fatalf("counts %v", counts)
	}
}

func TestWeightedSource(t *testing.T) {
	addrs := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80"}
	cs := clients(8000)
	assign := func(e *env) map[netip.Addr]string {
		out := map[netip.Addr]string{}
		for _, c := range cs {
			si, rel := e.connect(t, "b", c)
			rel()
			out[c] = si.Name
		}
		return out
	}
	e := newEnv(t)
	e.update(wbe("b", "source", []*int{nil, intp(1), intp(1), nil}, addrs...))
	base := assign(e)
	// Equal weights: plain rendezvous hashing (the 0.2.x mapping).
	b := e.m.table.Load().backends["b"]
	for _, c := range cs {
		var best *server
		var bs uint64
		for _, s := range b.servers {
			if sc := score(s.nameHash, clientHash(c)); best == nil || sc > bs {
				best, bs = s, sc
			}
		}
		if base[c] != best.id.server {
			t.Fatalf("client %s: %s, plain rendezvous %s", c, base[c], best.id.server)
		}
	}
	// s1 to weight 3: clients only move to s1, and s1 gets about 3/6.
	e.update(wbe("b", "source", []*int{intp(3), nil, nil, nil}, addrs...))
	heavy := assign(e)
	n1 := 0
	for c, n := range heavy {
		if n != base[c] && n != "s1" {
			t.Fatalf("client %s moved from %s to %s", c, base[c], n)
		}
		if n == "s1" {
			n1++
		}
	}
	if share := float64(n1) / float64(len(cs)); math.Abs(share-0.5) > 0.03 {
		t.Fatalf("s1 share %.3f, want 0.5", share)
	}
	// Weight 0 takes s1 out; its clients spread, the others stay.
	e.update(wbe("b", "source", []*int{intp(0), nil, nil, nil}, addrs...))
	for c, n := range assign(e) {
		if n == "s1" || (base[c] != "s1" && n != base[c]) {
			t.Fatalf("client %s: %s (base %s)", c, n, base[c])
		}
	}
}

func TestBackup(t *testing.T) {
	e := newEnv(t)
	b := be("b", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80", "10.0.0.4:80")
	b.Servers[2].Backup, b.Servers[3].Backup = true, true
	e.update(b)
	names := func(n int) map[string]int {
		out := map[string]int{}
		for range n {
			si, rel := e.connect(t, "b", netip.Addr{})
			rel()
			out[si.Name]++
		}
		return out
	}
	if got := names(10); got["s1"] != 5 || got["s2"] != 5 {
		t.Fatalf("primaries: %v", got)
	}
	e.net.set(func() { e.net.dialErr["10.0.0.1:80"] = refused })
	e.check(t, e.server(t, "b", "s1"))
	if got := names(10); got["s2"] != 10 {
		t.Fatalf("one primary left: %v", got)
	}
	e.net.set(func() { e.net.dialErr["10.0.0.2:80"] = refused })
	e.check(t, e.server(t, "b", "s2"))
	if got := names(10); got["s3"] != 5 || got["s4"] != 5 {
		t.Fatalf("backups: %v", got)
	}
	// A drained primary does not count either; a primary back up takes over.
	e.net.set(func() { delete(e.net.dialErr, "10.0.0.1:80") })
	if err := e.m.SetDrain("b", "s1", true); err != nil {
		t.Fatal(err)
	}
	e.check(t, e.server(t, "b", "s1"))
	e.check(t, e.server(t, "b", "s1"))
	if got := names(4); got["s3"] != 2 || got["s4"] != 2 {
		t.Fatalf("drained primary: %v", got)
	}
	_ = e.m.SetDrain("b", "s1", false)
	if got := names(4); got["s1"] != 4 {
		t.Fatalf("recovered primary: %v", got)
	}
	// Backups take no overflow: with the primary full, connections queue.
	b.Servers[0].MaxConnections = 1
	e.update(b)
	si, rel := e.connect(t, "b", netip.Addr{})
	if si.Name != "s1" {
		t.Fatalf("got %s", si.Name)
	}
	d := e.m.StartConnect("b", netip.Addr{})
	if _, _, r := d.Next(); r != PickFull {
		t.Fatalf("full primary: %v", r)
	}
	rel()
	if _, _, r := d.Next(); r != PickOK || d.Info().Name != "s1" {
		t.Fatalf("after release: %v %+v", r, d.Info())
	}
	d.Release()
}

func TestSlowStart(t *testing.T) {
	e := newEnv(t)
	b := be("b", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80")
	b.SlowStart = handoff.Duration(10 * time.Second)
	b.HealthCheck.Rise = 1
	e.update(b)
	// New servers do not slow-start.
	for _, st := range e.m.Status()[0].Servers {
		if st.EffectiveWeight != 0 || st.Weight != 1 {
			t.Fatalf("new server: %+v", st)
		}
	}
	s2 := e.server(t, "b", "s2")
	e.net.set(func() { e.net.dialErr["10.0.0.2:80"] = refused })
	e.check(t, s2)
	e.net.set(func() { delete(e.net.dialErr, "10.0.0.2:80") })
	e.check(t, s2) // up at e.now
	share := func() float64 {
		n := 0
		for range 2000 {
			si, rel := e.connect(t, "b", netip.Addr{})
			rel()
			if si.Name == "s2" {
				n++
			}
		}
		return float64(n) / 2000
	}
	for _, c := range []struct {
		at   time.Duration
		ew   float64 // s2's effective weight
		want float64 // s2's share
	}{{0, 0.05, 0.05 / 1.05}, {5 * time.Second, 0.525, 0.525 / 1.525}, {10 * time.Second, 0, 0.5}, {time.Hour, 0, 0.5}} {
		now := e.now
		e.now = now.Add(c.at)
		if st := e.m.Status()[0].Servers[1]; math.Abs(st.EffectiveWeight-c.ew) > 0.001 {
			t.Fatalf("at %v: effective weight %v, want %v", c.at, st.EffectiveWeight, c.ew)
		}
		if got := share(); math.Abs(got-c.want) > 0.01 {
			t.Fatalf("at %v: share %.3f, want %.3f", c.at, got, c.want)
		}
		e.now = now
	}
	// leastconn uses the effective weight too: 1 idle s2 in slow start vs 3 held on s1.
	b.Balance = "leastconn"
	e.update(b)
	e.now = e.now.Add(time.Second) // ew 0.145: (0+1)/0.145 > (3+1)/1
	for range 3 {
		e.connect(t, "b", netip.Addr{}) // held; s2 would need (active+1)/1 > 1/0.145
	}
	if a := e.server(t, "b", "s1").active.Load(); a != 3 {
		t.Fatalf("s1 active %d, want 3 (slow-starting s2 avoided)", a)
	}
	// Source ignores slow start.
	b.Balance = "source"
	e.update(b)
	if st := e.m.Status()[0].Servers[1]; st.EffectiveWeight != 0 {
		t.Fatalf("source reports slow start: %+v", st)
	}
}

func TestDrain(t *testing.T) {
	e := newEnv(t)
	cfg := be("b", "roundrobin", true, "10.0.0.1:80", "10.0.0.2:80")
	e.update(cfg)
	if err := e.m.SetDrain("x", "s1", true); err == nil {
		t.Fatal("unknown backend accepted")
	}
	if err := e.m.SetDrain("b", "s9", true); err == nil {
		t.Fatal("unknown server accepted")
	}
	_, held := e.connect(t, "b", netip.Addr{}) // s1
	if err := e.m.SetDrain("b", "s1", true); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if si, rel := e.connect(t, "b", netip.Addr{}); si.Name != "s2" {
			t.Fatalf("draining server picked")
		} else {
			rel()
		}
	}
	st := e.m.Status()[0].Servers[0]
	if !st.Draining || st.Eligible || !st.Up || st.Active != 1 {
		t.Fatalf("status %+v", st)
	}
	held()
	// Kept across Update (same identity) and across an upgrade.
	cfg.Servers[1].Weight = intp(3)
	e.update(cfg)
	if !e.server(t, "b", "s1").draining.Load() || e.server(t, "b", "s2").weight.Load() != 3 {
		t.Fatal("drain or weight not carried over")
	}
	state, err := e.m.State()
	if err != nil {
		t.Fatal(err)
	}
	e2 := newEnv(t)
	if err := e2.m.Restore(state); err != nil {
		t.Fatal(err)
	}
	e2.update(cfg)
	if !e2.server(t, "b", "s1").draining.Load() || e2.server(t, "b", "s2").draining.Load() {
		t.Fatal("drain not restored")
	}
	// Draining the last server: no server.
	_ = e2.m.SetDrain("b", "s2", true)
	if _, _, _, err := e2.m.Connect(context.Background(), "b", netip.Addr{}, nil); !errors.Is(err, ErrNoServer) {
		t.Fatalf("all draining: %v", err)
	}
	_ = e2.m.SetDrain("b", "s2", false)
	if si, _ := e2.connect(t, "b", netip.Addr{}); si.Name != "s2" {
		t.Fatalf("undrained: %+v", si)
	}
}

// TestStateRoundTripNewFields checks that the new optional state fields round-trip and that a
// state without them (an older process) still loads.
func TestStateRoundTripNewFields(t *testing.T) {
	e := newEnv(t)
	cfg := be("b", "roundrobin", true, "10.0.0.1:80")
	e.update(cfg)
	old := `{"format":1,"servers":[{"backend":"b","server":"s1","address":"10.0.0.1:80","send_proxy_v2":false,"up":false,"passed":true,"fails":3,"rises":0,"last_change":"2026-12-01T00:00:00Z"}]}`
	e2 := newEnv(t)
	if err := e2.m.Restore([]byte(old)); err != nil {
		t.Fatal(err)
	}
	e2.update(cfg)
	s := e2.server(t, "b", "s1")
	if s.up.Load() || s.draining.Load() || s.upSince.Load() != 0 {
		t.Fatal("old state")
	}
	// Restore does not start slow start.
	if st := e2.m.Status()[0].Servers[0]; st.EffectiveWeight != 0 {
		t.Fatalf("%+v", st)
	}
}
