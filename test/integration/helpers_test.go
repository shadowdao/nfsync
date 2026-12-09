//go:build integration

// Package integration_test runs nfsync's nftables backend against a real
// kernel. It must run as root with CAP_NET_ADMIN and CAP_SYS_ADMIN, inside
// the disposable container started by run.sh (`make integration`); tests
// skip otherwise.
//
// Network namespaces: each test that needs traffic creates two fresh
// namespaces, "server" and "client", each held open by a `unshare -n sleep`
// process (no /run/netns bind mounts, so this works wherever unshare(2)
// with CLONE_NEWNET is allowed, which is what CAP_SYS_ADMIN grants in the
// container). A veth pair created in the test's own namespace is moved into
// them with `ip link set ... netns <pid>`; commands run inside with
// `nsenter -t <pid> -n`. Go code enters a namespace on a locked OS thread
// via setns(2) (sockets stay in the namespace they were created in), and
// the applier is pointed at the server namespace with Options.NetNSFd. The
// nfsync table is only ever loaded into the server namespace, never into
// the container's own.
package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/testutil"
)

// netns is a network namespace kept alive by a sleeping process.
type netns struct {
	name string
	cmd  *exec.Cmd
	pid  int
	fd   int // open /proc/<pid>/ns/net
}

func newNetns(t *testing.T, name string) *netns {
	t.Helper()
	cmd := exec.Command("unshare", "-n", "sleep", "3600")
	if err := cmd.Start(); err != nil {
		t.Fatalf("unshare -n: %v", err)
	}
	ns := &netns{name: name, cmd: cmd, pid: cmd.Process.Pid}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	// Wait until the child has switched namespaces.
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/proc/%d/ns/net", ns.pid)
	deadline := time.Now().Add(5 * time.Second)
	for {
		l, err := os.Readlink(path)
		if err == nil && l != self {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("namespace of %s never changed (%v)", name, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ns.fd = fd
	t.Cleanup(func() { _ = unix.Close(fd) })
	ns.run(t, "ip", "link", "set", "lo", "up")
	return ns
}

// run executes a command inside the namespace and fails the test on error.
func (ns *netns) run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ns.exec(args...)
	if err != nil {
		t.Fatalf("[%s] %s: %v\n%s", ns.name, strings.Join(args, " "), err, out)
	}
	return out
}

func (ns *netns) exec(args ...string) (string, error) {
	full := append([]string{"-t", fmt.Sprint(ns.pid), "-n", "--"}, args...)
	out, err := exec.Command("nsenter", full...).CombinedOutput()
	return string(out), err
}

// do runs f on an OS thread switched into the namespace.
func (ns *netns) do(f func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// The thread is not unlocked if restoring fails, so it dies with
		// the goroutine instead of returning to the pool in the wrong netns.
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(ns.fd, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("setns: %w", err)
			return
		}
		ferr := f()
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("restore netns: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- ferr
	}()
	return <-errc
}

// Addresses of the two-namespace topology.
var (
	serverV4 = netip.MustParseAddr("10.99.0.1")
	serverV6 = netip.MustParseAddr("fd00:99::1")
	clientA  = netip.MustParseAddr("10.99.0.2") // never blocked by policies
	clientB  = netip.MustParseAddr("10.99.0.3") // the one that gets blocked
	clientA6 = netip.MustParseAddr("fd00:99::2")
	clientB6 = netip.MustParseAddr("fd00:99::3")
)

type topology struct {
	server, client *netns
}

// newTopology builds server <-veth-> client.
func newTopology(t *testing.T) *topology {
	t.Helper()
	testutil.RequireNetAdmin(t)
	if _, err := exec.LookPath("nsenter"); err != nil {
		t.Skip("nsenter not installed")
	}
	srv, cli := newNetns(t, "server"), newNetns(t, "client")
	// veth names must be unique in the test's own namespace while they
	// briefly live there.
	suffix := fmt.Sprint(os.Getpid()%10000, "x", time.Now().UnixNano()%10000)
	vs, vc := "nfs"+suffix, "nfc"+suffix
	if out, err := exec.Command("ip", "link", "add", vs, "type", "veth", "peer", "name", vc).CombinedOutput(); err != nil {
		t.Fatalf("ip link add veth: %v\n%s", err, out)
	}
	for _, mv := range [][2]string{{vs, fmt.Sprint(srv.pid)}, {vc, fmt.Sprint(cli.pid)}} {
		if out, err := exec.Command("ip", "link", "set", mv[0], "netns", mv[1]).CombinedOutput(); err != nil {
			t.Fatalf("move %s: %v\n%s", mv[0], err, out)
		}
	}
	srv.run(t, "ip", "addr", "add", serverV4.String()+"/24", "dev", vs)
	srv.run(t, "ip", "addr", "add", serverV6.String()+"/64", "dev", vs, "nodad")
	srv.run(t, "ip", "link", "set", vs, "up")
	for _, a := range []netip.Addr{clientA, clientB} {
		cli.run(t, "ip", "addr", "add", a.String()+"/24", "dev", vc)
	}
	for _, a := range []netip.Addr{clientA6, clientB6} {
		cli.run(t, "ip", "addr", "add", a.String()+"/64", "dev", vc, "nodad")
	}
	cli.run(t, "ip", "link", "set", vc, "up")
	waitLinkReady(t, srv, vs)
	waitLinkReady(t, cli, vc)
	return &topology{server: srv, client: cli}
}

// waitLinkReady waits until dev in ns is operationally up and has its real
// qdisc attached. A veth end brought up before its peer has no carrier, so
// the kernel defers attaching its qdisc (dev_activate) to the asynchronous
// linkwatch worker; until then the device has the noop qdisc, which drops
// every packet. A test that dials right after setup can then lose the ARP
// reply from the server end: the client's SYN waits in its ARP queue until
// the 1s ARP retry, past the 700ms dial timeout of reachable, and the port
// looks blocked although no firewall is loaded. Measured on EC2 without
// this wait: 6 of 30 fresh topologies on Debian 12 (6.1) and 1 of 30 on
// Rocky 8 (4.18) failed the first dial (client TCP OutSegs=1, server
// InSegs=0); with it, none did. It is timing, not kernel-specific.
func waitLinkReady(t *testing.T, ns *netns, dev string) {
	t.Helper()
	start := time.Now()
	var first, out string
	polls := 0
	for {
		polls++
		var err error
		out, err = ns.exec("ip", "-o", "link", "show", "dev", dev)
		if err != nil {
			t.Fatalf("[%s] ip link show %s: %v\n%s", ns.name, dev, err, out)
		}
		out = strings.TrimSpace(out)
		if first == "" {
			first = out
		}
		if strings.Contains(out, ",LOWER_UP") && strings.Contains(out, " state UP ") && !strings.Contains(out, " qdisc noop ") {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("[%s] %s not ready after 5s: %s", ns.name, dev, out)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if polls > 1 {
		t.Logf("[%s] %s ready after %v (was: %s)", ns.name, dev, time.Since(start).Round(time.Millisecond), linkSummary(first))
	}
}

// linkSummary keeps the flags, qdisc and state fields of an `ip -o link`
// line.
func linkSummary(line string) string {
	f := strings.Fields(line)
	var keep []string
	for i, w := range f {
		switch {
		case strings.HasPrefix(w, "<"):
			keep = append(keep, w)
		case (w == "qdisc" || w == "state") && i+1 < len(f):
			keep = append(keep, w+" "+f[i+1])
		}
	}
	return strings.Join(keep, " ")
}

// applier returns an applier bound to the server namespace (o.NetNSFd is
// overridden).
func (tp *topology) applier(t *testing.T, o nftables.Options) *nftables.Applier {
	o.NetNSFd = tp.server.fd
	return newApplier(t, o)
}

func newApplier(t *testing.T, o nftables.Options) *nftables.Applier {
	t.Helper()
	a, err := nftables.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// listen starts a TCP echo server on port in the server namespace (dual
// stack) and returns a stop function.
func (tp *topology) listen(t *testing.T, port int) {
	t.Helper()
	var ln net.Listener
	if err := tp.server.do(func() (err error) {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port))
		return err
	}); err != nil {
		t.Fatalf("listen %d: %v", port, err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		// Close server-side connections too: a client's FIN may be dropped
		// by the firewall, and io.Copy would otherwise wait for TCP to
		// give up.
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
}

// dial connects from src (in the client namespace) to dst:port.
func (tp *topology) dial(src, dst netip.Addr, port int, timeout time.Duration) (net.Conn, error) {
	var c net.Conn
	err := tp.client.do(func() (err error) {
		d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
		c, err = d.Dial("tcp", netip.AddrPortFrom(dst, uint16(port)).String())
		return err
	})
	return c, err
}

// reachable reports whether a TCP echo round trip from src to dst:port
// succeeds within ~1s.
func (tp *topology) reachable(src, dst netip.Addr, port int) bool {
	c, err := tp.dial(src, dst, port, 700*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line == "ping\n"
}

func expectReach(t *testing.T, tp *topology, src, dst netip.Addr, port int, want bool) {
	t.Helper()
	if got := tp.reachable(src, dst, port); got != want {
		t.Errorf("%v -> %v:%d reachable = %v, want %v", src, dst, port, got, want)
	}
}

// nft runs the nft CLI in ns.
func nftCLI(t *testing.T, ns *netns, args ...string) string {
	t.Helper()
	return ns.run(t, append([]string{"nft"}, args...)...)
}

// Ruleset construction. These follow the layout documented in package ir by
// hand, so the backend can be tested independently of the renderer; switch
// buildRuleset to render.Render once end-to-end tests are wanted.

const (
	sshPort    = 22
	policyPort = 8080
	otherPort  = 9090
)

type policySpec struct {
	name        string
	allowListed bool // allow_listed (default drop) vs deny_listed (default accept)
	port        uint16
	allow, deny []netip.Prefix
}

func split(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func setSize(n int) uint32 {
	s := uint32(1024)
	for s < uint32(4*n) {
		s *= 2
	}
	return s
}

func addrSets(rs *ir.Ruleset, base string, ps []netip.Prefix) (v4, v6 string) {
	p4, p6 := split(ps)
	v4, v6 = base+"_v4", base+"_v6"
	rs.Sets = append(rs.Sets,
		ir.Set{Name: v4, Family: ir.IPv4, Size: setSize(len(p4)), Elements: p4},
		ir.Set{Name: v6, Family: ir.IPv6, Size: setSize(len(p6)), Elements: p6})
	return v4, v6
}

// buildRuleset renders: safe list (tcp/22 from safe), essentials, one chain
// per policy, ct established accept, final drop (default_inbound = drop).
func buildRuleset(safe []netip.Prefix, pols ...policySpec) *ir.Ruleset {
	rs := &ir.Ruleset{Table: nftables.DefaultTable}
	inbound := ir.Chain{Name: "inbound", Rules: []ir.Rule{
		{Match: ir.Match{IIF: "lo"}, Verdict: ir.Accept},
		{Match: ir.Match{L4Proto: ir.ICMPv6, ICMPTypes: []string{"destination-unreachable", "packet-too-big", "time-exceeded",
			"parameter-problem", "nd-router-advert", "nd-neighbor-solicit", "nd-neighbor-advert"}}, Verdict: ir.Accept, Comment: "essential:icmpv6"},
		{Match: ir.Match{L4Proto: ir.ICMP, ICMPTypes: []string{"destination-unreachable", "time-exceeded", "parameter-problem"}}, Verdict: ir.Accept, Comment: "essential:icmp"},
		{Match: ir.Match{NFProto: ir.IPv4, L4Proto: ir.UDP, SPorts: []ir.PortRange{{From: 67, To: 67}}, DPorts: []ir.PortRange{{From: 68, To: 68}}}, Verdict: ir.Accept, Comment: "essential:dhcpv4-client"},
	}}
	s4, s6 := addrSets(rs, "safe_mgmt", safe)
	for _, s := range []string{s4, s6} {
		inbound.Rules = append(inbound.Rules, ir.Rule{
			Match:   ir.Match{SrcSet: s, L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: sshPort, To: sshPort}}},
			Verdict: ir.Accept, Counter: true, Comment: "safe:mgmt",
		})
	}
	var polChains []ir.Chain
	for _, p := range pols {
		chain := "pol_" + p.name
		inbound.Rules = append(inbound.Rules, ir.Rule{
			Match:   ir.Match{CtDirectionOriginal: true, L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: p.port, To: p.port}}},
			Verdict: ir.Jump, Target: chain, Comment: "policy:" + p.name,
		})
		pc := ir.Chain{Name: chain}
		d4, d6 := addrSets(rs, "list_"+p.name+"_deny", p.deny)
		a4, a6 := addrSets(rs, "list_"+p.name+"_allow", p.allow)
		for _, s := range []string{d4, d6} {
			pc.Rules = append(pc.Rules, ir.Rule{Match: ir.Match{SrcSet: s}, Verdict: ir.Drop, Counter: true, Comment: "policy:" + p.name + " deny"})
		}
		for _, s := range []string{a4, a6} {
			pc.Rules = append(pc.Rules, ir.Rule{Match: ir.Match{SrcSet: s}, Verdict: ir.Accept, Counter: true, Comment: "policy:" + p.name + " allow"})
		}
		def := ir.Accept
		if p.allowListed {
			def = ir.Drop
		}
		pc.Rules = append(pc.Rules, ir.Rule{Verdict: def, Counter: true, Comment: "policy:" + p.name + " default"})
		polChains = append(polChains, pc)
	}
	inbound.Rules = append(inbound.Rules,
		ir.Rule{Match: ir.Match{CtStates: []string{"established", "related"}}, Verdict: ir.Accept},
		ir.Rule{Match: ir.Match{FibDaddrLocal: true}, Verdict: ir.Drop, Counter: true, Comment: "default_inbound:drop"},
	)
	rs.Chains = append([]ir.Chain{
		{Name: "prerouting", Hook: "prerouting", Priority: -150, Policy: ir.Accept, Rules: []ir.Rule{
			{Match: ir.Match{FibDaddrLocal: true}, Verdict: ir.Jump, Target: "inbound"},
		}},
		inbound,
	}, polChains...)
	return rs
}

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		a := netip.MustParseAddr(s)
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

func host(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// mustApply validates then applies.
func mustApply(t *testing.T, a *nftables.Applier, rs *ir.Ruleset) {
	t.Helper()
	ctx := context.Background()
	if err := a.Validate(ctx, rs); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatalf("apply: %v", err)
	}
}

// stripCounters removes counter values from nft text output.
func stripCounters(s string) string {
	var b bytes.Buffer
	for _, f := range strings.Split(s, "\n") {
		if i := strings.Index(f, "counter packets "); i >= 0 {
			rest := f[i+len("counter packets "):]
			// "N bytes M ..." -> drop the two numbers
			parts := strings.SplitN(rest, " ", 4)
			if len(parts) >= 3 {
				tail := ""
				if len(parts) == 4 {
					tail = " " + parts[3]
				}
				f = f[:i] + "counter" + tail
			}
		}
		b.WriteString(f)
		b.WriteString("\n")
	}
	return b.String()
}

// kernelMajor returns the running kernel's major version.
func kernelMajor(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	var major int
	if _, err := fmt.Sscanf(string(b), "%d.", &major); err != nil {
		t.Fatalf("kernel release %q: %v", b, err)
	}
	return major
}
