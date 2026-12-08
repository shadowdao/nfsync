//go:build integration

package integration_test

// Revocation (spec section 8) against a real kernel: conntrack entries of
// newly blocked flows are deleted and their server-side sockets destroyed
// (SOCK_DESTROY), within the safety rails. The ruleset is rendered from
// config policies by render.Render, so the revoker's view and the kernel
// agree. The revoker runs in the server namespace (Options.NetNSFd).

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/revoke"
)

const rvSafePort = 2222

// rvServer is an echo server in the server namespace that records when each
// accepted connection's Read fails (peer gone or socket destroyed).
type rvServer struct {
	mu    sync.Mutex
	conns map[netip.AddrPort]*rvConn // by client address
}

type rvConn struct {
	c      net.Conn
	closed chan struct{}
	err    error
	at     time.Time
}

func rvListen(t *testing.T, tp *topology, ports ...int) *rvServer {
	t.Helper()
	s := &rvServer{conns: map[netip.AddrPort]*rvConn{}}
	for _, port := range ports {
		var ln net.Listener
		if err := tp.server.do(func() (err error) {
			ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port))
			return err
		}); err != nil {
			t.Fatalf("listen %d: %v", port, err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				rc := &rvConn{c: c, closed: make(chan struct{})}
				peer := c.RemoteAddr().(*net.TCPAddr).AddrPort()
				peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
				s.mu.Lock()
				s.conns[peer] = rc
				s.mu.Unlock()
				go func() {
					_, err := io.Copy(c, c)
					if err == nil {
						err = io.EOF
					}
					rc.err, rc.at = err, time.Now()
					close(rc.closed)
				}()
				t.Cleanup(func() { c.Close() })
			}
		}()
	}
	return s
}

// conn returns the server side of the connection from client.
func (s *rvServer) conn(t *testing.T, client netip.AddrPort) *rvConn {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		c := s.conns[client]
		s.mu.Unlock()
		if c != nil {
			return c
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server never accepted %v", client)
	return nil
}

// rvDial connects and does one echo round trip.
func rvDial(t *testing.T, tp *topology, src netip.Addr, port int) (net.Conn, netip.AddrPort) {
	t.Helper()
	c, err := tp.dial(src, serverV4, port, time.Second)
	if err != nil {
		t.Fatalf("dial %v -> :%d: %v", src, port, err)
	}
	t.Cleanup(func() { c.Close() })
	if !rvEcho(c) {
		t.Fatalf("no echo on a fresh connection from %v to :%d", src, port)
	}
	return c, c.LocalAddr().(*net.TCPAddr).AddrPort()
}

func rvEcho(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err == nil
}

// ctHas reports whether the server namespace's conntrack table has a TCP
// entry whose original source is src.
func ctHas(t *testing.T, tp *topology, src netip.AddrPort) bool {
	t.Helper()
	var found bool
	if err := tp.server.do(func() error {
		c, err := conntrack.Dial(nil)
		if err != nil {
			return err
		}
		defer c.Close()
		flows, err := c.Dump(nil)
		if err != nil {
			return err
		}
		for _, f := range flows {
			o := f.TupleOrig
			if o.Proto.Protocol == 6 && o.IP.SourceAddress == src.Addr() && o.Proto.SourcePort == src.Port() {
				found = true
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("conntrack dump: %v", err)
	}
	return found
}

type rvCase struct {
	safe          []config.SafeEntry
	before, after config.Policy
	listsBefore   map[string]lists.List
	listsAfter    map[string]lists.List
}

func rvRender(t *testing.T, safe []config.SafeEntry, p config.Policy, ls map[string]lists.List) (*ir.Ruleset, *revoke.View) {
	t.Helper()
	in := render.Input{Table: nftables.DefaultTable, DefaultInbound: config.InboundDrop, SafeList: safe,
		Policies: []render.PolicyInput{{Policy: p, State: render.Enforcing}}, Lists: ls}
	rs, err := render.Render(in)
	if err != nil {
		t.Fatal(err)
	}
	return rs, &revoke.View{SafeList: safe, Policies: []revoke.PolicyView{{Policy: p, State: render.Enforcing}}, Lists: ls}
}

func rvList(ps ...netip.Prefix) lists.List { return lists.Normalize(ps) }

func rvPolicy(mode string, rv *config.Revocation) config.Policy {
	p := config.Policy{Name: "web", Mode: mode, Revocation: rv,
		Ports: config.Ports{TCP: []config.PortRange{{From: policyPort, To: policyPort}, {From: rvSafePort, To: rvSafePort}}}}
	if mode == config.PolicyAllowListed {
		p.Allow = []string{"allow"}
	} else {
		p.Deny = []string{"deny"}
	}
	return p
}

func rvRevoker(t *testing.T, tp *topology, excludeOwn bool) *revoke.Revoker {
	sys := revoke.System{}
	if !excludeOwn {
		// The test's server sockets belong to this process; the real
		// agent never kills its own sockets, which would skip them all.
		sys.OwnInodes = func() (map[uint32]bool, error) { return nil, nil }
	}
	r := revoke.New(revoke.Options{
		Settings: config.RevocationConfig{},
		NetNSFd:  tp.server.fd,
		Log:      slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})),
		System:   sys,
	})
	r.Probe()
	return r
}

// setup applies the before state, opens connections, applies the after
// state and runs the revoker.
func (c rvCase) run(t *testing.T, tp *topology, rev *revoke.Revoker, open func()) *report.RevocationRun {
	t.Helper()
	a := tp.applier(t, nftables.Options{})
	rsBefore, vBefore := rvRender(t, c.safe, c.before, c.listsBefore)
	mustApply(t, a, rsBefore)
	open()
	rsAfter, vAfter := rvRender(t, c.safe, c.after, c.listsAfter)
	mustApply(t, a, rsAfter)
	start := time.Now()
	run := rev.Run(context.Background(), vBefore, vAfter, revoke.TriggerApply)
	if run == nil {
		t.Fatal("revoker did nothing")
	}
	t.Logf("revocation took %v: %+v", time.Since(start), *run)
	return run
}

func expectClosedWithin(t *testing.T, name string, c *rvConn, d time.Duration) {
	t.Helper()
	select {
	case <-c.closed:
		t.Logf("%s: server read ended: %v", name, c.err)
	case <-time.After(d):
		t.Errorf("%s: server-side socket still open %v after revocation", name, d)
	}
}

func expectOpen(t *testing.T, name string, c *rvConn) {
	t.Helper()
	select {
	case <-c.closed:
		t.Errorf("%s: server-side socket closed (%v), want open", name, c.err)
	default:
	}
}

func TestRevocationCapabilities(t *testing.T) {
	tp := newTopology(t)
	st := rvRevoker(t, tp, true).Status()
	t.Logf("capabilities: conntrack %+v, sockets %+v", st.Conntrack, st.Sockets)
	if !st.Conntrack.Supported {
		t.Errorf("conntrack revocation unsupported: %s", st.Conntrack.Detail)
	}
}

func TestRevocationKillsEstablished(t *testing.T) {
	denyBefore := map[string]lists.List{"deny": rvList(pfx("203.0.113.0/24")...)}
	denyAfter := map[string]lists.List{"deny": rvList(pfx("203.0.113.0/24", clientB.String())...)}
	allowBefore := map[string]lists.List{"allow": rvList(pfx(clientA.String(), clientB.String())...)}
	allowAfter := map[string]lists.List{"allow": rvList(pfx(clientA.String())...)}
	off := false
	cases := []struct {
		name string
		c    rvCase
		kill bool
	}{
		{"deny_listed add to deny", rvCase{before: rvPolicy(config.PolicyDenyListed, nil), after: rvPolicy(config.PolicyDenyListed, nil),
			listsBefore: denyBefore, listsAfter: denyAfter}, true},
		{"allow_listed remove from allow", rvCase{before: rvPolicy(config.PolicyAllowListed, nil), after: rvPolicy(config.PolicyAllowListed, nil),
			listsBefore: allowBefore, listsAfter: allowAfter}, true},
		{"deny_listed drop_established false", rvCase{before: rvPolicy(config.PolicyDenyListed, nil),
			after:       rvPolicy(config.PolicyDenyListed, &config.Revocation{DropEstablished: &off}),
			listsBefore: denyBefore, listsAfter: denyAfter}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTopology(t)
			srv := rvListen(t, tp, policyPort)
			rev := rvRevoker(t, tp, false)
			sockets := rev.Status().Sockets.Supported
			var victim, bystander net.Conn
			var vAddr, bAddr netip.AddrPort
			a := tp.applier(t, nftables.Options{})
			rsBefore, vBefore := rvRender(t, nil, tc.c.before, tc.c.listsBefore)
			mustApply(t, a, rsBefore)
			victim, vAddr = rvDial(t, tp, clientB, policyPort)
			bystander, bAddr = rvDial(t, tp, clientA, policyPort)
			if !ctHas(t, tp, vAddr) {
				t.Fatal("no conntrack entry for the victim before revocation")
			}
			rsAfter, vAfter := rvRender(t, nil, tc.c.after, tc.c.listsAfter)
			mustApply(t, a, rsAfter)
			run := rev.Run(context.Background(), vBefore, vAfter, revoke.TriggerApply)
			if !tc.kill {
				if run != nil && run.FlowsKilled+run.SocketsKilled != 0 {
					t.Errorf("killed with drop_established false: %+v", run)
				}
				if !ctHas(t, tp, vAddr) {
					t.Error("conntrack entry deleted with drop_established false")
				}
				expectOpen(t, "victim", srv.conn(t, vAddr))
				if rvEcho(victim) {
					t.Error("victim still gets echoes: the rules did not drop it")
				}
				return
			}
			if run == nil {
				t.Fatal("no revocation run")
			}
			t.Logf("run: %+v", *run)
			if run.FlowsKilled != 1 || len(run.Policies) != 1 || run.Policies[0].Skipped != "" || len(run.Errors) != 0 {
				t.Errorf("run %+v", run)
			}
			if ctHas(t, tp, vAddr) {
				t.Error("victim's conntrack entry survived")
			}
			if !ctHas(t, tp, bAddr) {
				t.Error("bystander's conntrack entry deleted")
			}
			if sockets {
				if run.SocketsKilled != 1 {
					t.Errorf("sockets killed %d, want 1", run.SocketsKilled)
				}
				expectClosedWithin(t, "victim", srv.conn(t, vAddr), time.Second)
			} else {
				t.Log("SOCK_DESTROY unsupported here; socket layer not checked")
			}
			expectOpen(t, "bystander", srv.conn(t, bAddr))
			if !rvEcho(bystander) {
				t.Error("bystander lost its connection")
			}
		})
	}
}

// A flow from a revoked address to a safe-list port survives; its flow to
// a policy port does not.
func TestRevocationSafeListSurvives(t *testing.T) {
	tp := newTopology(t)
	srv := rvListen(t, tp, policyPort, rvSafePort)
	rev := rvRevoker(t, tp, false)
	safe := []config.SafeEntry{{Name: "ops", Proto: "tcp", Ports: []config.PortRange{{From: rvSafePort, To: rvSafePort}},
		Sources: []string{clientB.String() + "/32"}}}
	c := rvCase{safe: safe, before: rvPolicy(config.PolicyDenyListed, nil), after: rvPolicy(config.PolicyDenyListed, nil),
		listsBefore: map[string]lists.List{"deny": rvList()}, listsAfter: map[string]lists.List{"deny": rvList(pfx(clientB.String())...)}}
	var safeConn net.Conn
	var safeAddr, polAddr netip.AddrPort
	run := c.run(t, tp, rev, func() {
		safeConn, safeAddr = rvDial(t, tp, clientB, rvSafePort)
		_, polAddr = rvDial(t, tp, clientB, policyPort)
	})
	if run.FlowsKilled != 1 {
		t.Errorf("flows killed %d, want 1", run.FlowsKilled)
	}
	if !ctHas(t, tp, safeAddr) || ctHas(t, tp, polAddr) {
		t.Errorf("conntrack: safe flow present %v (want true), policy flow present %v (want false)",
			ctHas(t, tp, safeAddr), ctHas(t, tp, polAddr))
	}
	expectOpen(t, "safe", srv.conn(t, safeAddr))
	if !rvEcho(safeConn) {
		t.Error("safe-list connection broken")
	}
}

// Above max_kills nothing is killed and the policy is flagged; the rules
// still drop the flows.
func TestRevocationMaxKills(t *testing.T) {
	tp := newTopology(t)
	srv := rvListen(t, tp, policyPort)
	rev := rvRevoker(t, tp, false)
	c := rvCase{before: rvPolicy(config.PolicyDenyListed, nil),
		after:       rvPolicy(config.PolicyDenyListed, &config.Revocation{MaxKills: 2}),
		listsBefore: map[string]lists.List{"deny": rvList()}, listsAfter: map[string]lists.List{"deny": rvList(pfx(clientB.String())...)}}
	var addrs []netip.AddrPort
	var conns []net.Conn
	run := c.run(t, tp, rev, func() {
		for range 3 {
			cn, a := rvDial(t, tp, clientB, policyPort)
			conns, addrs = append(conns, cn), append(addrs, a)
		}
	})
	if run.FlowsKilled != 0 || run.SocketsKilled != 0 || len(run.Policies) != 1 ||
		run.Policies[0].Skipped != "max_kills" || run.Policies[0].Limit != 2 || run.Policies[0].Flows != 3 {
		t.Errorf("run %+v", run)
	}
	for i, a := range addrs {
		if !ctHas(t, tp, a) {
			t.Errorf("conn %d: conntrack entry deleted despite the limit", i)
		}
		expectOpen(t, fmt.Sprint("conn ", i), srv.conn(t, a))
	}
	if rvEcho(conns[0]) {
		t.Error("revoked flow still passes: rules not in force")
	}
}

// The agent's own sockets are never destroyed (here the test process plays
// the agent: its server sockets are excluded), while conntrack still is
// cleaned up.
func TestRevocationOwnSocketsExcluded(t *testing.T) {
	tp := newTopology(t)
	srv := rvListen(t, tp, policyPort)
	rev := rvRevoker(t, tp, true)
	c := rvCase{before: rvPolicy(config.PolicyDenyListed, nil), after: rvPolicy(config.PolicyDenyListed, nil),
		listsBefore: map[string]lists.List{"deny": rvList()}, listsAfter: map[string]lists.List{"deny": rvList(pfx(clientB.String())...)}}
	var addr netip.AddrPort
	run := c.run(t, tp, rev, func() { _, addr = rvDial(t, tp, clientB, policyPort) })
	if run.SocketsKilled != 0 || run.FlowsKilled != 1 {
		t.Errorf("run %+v", run)
	}
	expectOpen(t, "own", srv.conn(t, addr))
}
