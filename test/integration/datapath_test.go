//go:build integration

package integration_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/ir"
)

// Datapath atomicity of set updates.
//
// TestElementSyncAtomicForReaders checks what netlink readers see while a
// 50k-element set is rewritten; `nft list set` can print a mixed dump on some
// kernels because it reads the set over several messages. What matters for a
// firewall is packet matching: this test checks that the datapath never sees
// an intermediate state, by sending packets from an address that is denied
// in every committed state while the set alternates between two 50k-element
// lists, and counting how many of them arrive.
//
// Addresses (client namespace, all in 10.99.0.0/24):
//
//	C = clientB    10.99.0.3   in BOTH lists (their only common element): denied
//	                           in every state, so zero packets may arrive
//	D = clientA    10.99.0.2   in neither list, adjacent to C: control
//	E = dpAddrE    10.99.0.100 in neither list; its neighbours .98 (list 1)
//	                           and .102 (list 2) churn on every update
//
// The rest of each list: list 1 has 10.99.0.5 and 10.99.0.98, list 2 has
// 10.99.0.7 and 10.99.0.102, plus 49,997 /24s each from largeV4 (even vs odd:
// no element in common). So every update rewrites the interval boundaries
// right next to C and E.
//
// Protocol: UDP to dpPort, where the policy jump matches `ct direction
// original udp dport` and comes before `ct state established,related accept`
// in the inbound chain. Every datagram from the client is original
// direction, so each one is evaluated against the deny set. To make sure
// established conntrack state cannot mask anything, C sends on two kinds of
// flows:
//
//   - one connected socket whose flow was made ESTABLISHED (echoed by the
//     listener) before C was denied; a counter-only chain in a separate
//     table (priority -151, before nfsync's -150) proves these packets reach
//     nfsync's hook in ct state established;
//   - a fresh socket (new source port) per packet, ct state new.
//
// D and E send on connected, established flows.

const dpPort = 8080

// itKernelRelease, if set (NFSYNC_IT_KERNEL_RELEASE), is the kernel release
// TestDatapathNeverOpensDuringUpdates's appliers assume instead of the
// running one (Options.KernelRelease), to exercise another kernel's set
// update policy locally, e.g. "4.18.0" for the staged rebuilds (D21).
var itKernelRelease = os.Getenv("NFSYNC_IT_KERNEL_RELEASE")

// kernelReleaseMajor returns the major version of a kernel release string
// (0 if it does not parse).
func kernelReleaseMajor(rel string) int {
	var major int
	_, _ = fmt.Sscanf(rel, "%d.", &major)
	return major
}

var dpAddrE = netip.MustParseAddr("10.99.0.100")

// Prober ids carried in the payload.
const (
	probeCEst = iota
	probeCFresh
	probeD
	probeE
	numProbes
)

var probeNames = [numProbes]string{"C (established flow)", "C (fresh source port per packet)", "D (control)", "E (between churning elements)"}

// dpRuleset is buildRuleset with the policy on UDP instead of TCP.
func dpRuleset(deny []netip.Prefix) *ir.Ruleset {
	rs := buildRuleset(pfx("192.0.2.0/24"), policySpec{name: "dp", port: dpPort, deny: deny})
	n := 0
	for i := range rs.Chains {
		for j := range rs.Chains[i].Rules {
			if r := &rs.Chains[i].Rules[j]; r.Comment == "policy:dp" {
				r.Match.L4Proto = ir.UDP
				n++
			}
		}
	}
	if n != 1 {
		panic(fmt.Sprintf("dpRuleset: %d policy jump rules", n))
	}
	return rs
}

// udpCounter is a UDP listener in the server namespace that counts arrivals
// per prober and echoes datagrams flagged as warm-up.
type udpCounter struct {
	conn  *net.UDPConn
	got   [numProbes]atomic.Int64
	wrong atomic.Int64 // payload/source mismatch or unknown sender
	// phase is set by the test: update index*2, +1 while Apply runs.
	phase    atomic.Int64
	firstC   atomic.Value // string
	firstCAt atomic.Int64
	done     chan struct{}
}

const (
	probeMagic = 0xd7
	flagEcho   = 1
	probeLen   = 16
)

func encodeProbe(b []byte, id int, flags byte, seq uint64) {
	b[0], b[1], b[2] = probeMagic, byte(id), flags
	binary.BigEndian.PutUint64(b[3:], seq)
}

func startUDPCounter(t *testing.T, tp *topology) *udpCounter {
	t.Helper()
	u := &udpCounter{done: make(chan struct{})}
	if err := tp.server.do(func() (err error) {
		u.conn, err = net.ListenUDP("udp4", &net.UDPAddr{Port: dpPort})
		return err
	}); err != nil {
		t.Fatalf("listen udp %d: %v", dpPort, err)
	}
	_ = u.conn.SetReadBuffer(8 << 20)
	t.Cleanup(func() {
		u.conn.Close()
		<-u.done
	})
	srcOf := map[int]netip.Addr{probeCEst: clientB, probeCFresh: clientB, probeD: clientA, probeE: dpAddrE}
	go func() {
		defer close(u.done)
		buf := make([]byte, 64)
		for {
			n, from, err := u.conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n != probeLen || buf[0] != probeMagic || int(buf[1]) >= numProbes {
				u.wrong.Add(1)
				continue
			}
			id := int(buf[1])
			src := from.Addr().Unmap()
			if srcOf[id] != src {
				u.wrong.Add(1)
				continue
			}
			if buf[2]&flagEcho != 0 {
				_, _ = u.conn.WriteToUDPAddrPort(buf[:n], from)
				continue // warm-up traffic is not counted
			}
			if u.got[id].Add(1) == 1 && src == clientB {
				ph := u.phase.Load()
				u.firstC.Store(fmt.Sprintf("%s seq %d from %v arrived during update %d (apply in flight: %v)",
					probeNames[id], binary.BigEndian.Uint64(buf[3:]), from, ph/2, ph%2 == 1))
				u.firstCAt.Store(time.Now().UnixNano())
			}
		}
	}()
	return u
}

func (u *udpCounter) snapshot() (s [numProbes]int64) {
	for i := range s {
		s[i] = u.got[i].Load()
	}
	return s
}

// dialUDP opens a connected UDP socket from src to the server in the client
// namespace (must run on a thread in that namespace, i.e. inside
// client.do, or be wrapped by it).
func dialUDP(src netip.Addr, port int) (*net.UDPConn, error) {
	return net.DialUDP("udp4", &net.UDPAddr{IP: src.AsSlice(), Port: port}, &net.UDPAddr{IP: serverV4.AsSlice(), Port: dpPort})
}

// warmUp sends echo-flagged datagrams on c until one comes back, which
// makes the flow ESTABLISHED in the server's conntrack.
func warmUp(c *net.UDPConn, id int) error {
	b := make([]byte, probeLen)
	rb := make([]byte, 64)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		encodeProbe(b, id, flagEcho, 0)
		if _, err := c.Write(b); err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := c.Read(rb); err == nil && n == probeLen && rb[1] == byte(id) {
			_ = c.SetReadDeadline(time.Time{})
			return nil
		}
	}
	return errors.New("no echo")
}

// prober sends paced UDP probes from the client namespace.
type prober struct {
	sent    [numProbes]atomic.Int64
	sendErr [numProbes]atomic.Int64
	stop    chan struct{}
	wg      sync.WaitGroup
	errs    chan error
}

// Pacing: every tick (1ms) each prober goroutine sends perTick datagrams,
// i.e. up to ~perTick*1000 per second per goroutine.
const perTick = 4

func startProbers(t *testing.T, tp *topology, cEst, d, e *net.UDPConn) *prober {
	t.Helper()
	p := &prober{stop: make(chan struct{}), errs: make(chan error, 4)}
	run := func(f func(seq uint64)) {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			// Runs on a thread inside the client namespace: fresh sockets
			// opened in f are created there.
			p.errs <- tp.client.do(func() error {
				tick := time.NewTicker(time.Millisecond)
				defer tick.Stop()
				var seq uint64
				for {
					select {
					case <-p.stop:
						return nil
					case <-tick.C:
					}
					for range perTick {
						seq++
						f(seq)
					}
				}
			})
		}()
	}
	send := func(c *net.UDPConn, id int, seq uint64) {
		var b [probeLen]byte
		encodeProbe(b[:], id, 0, seq)
		p.sent[id].Add(1)
		if _, err := c.Write(b[:]); err != nil {
			p.sendErr[id].Add(1)
		}
	}
	// C: alternate the established flow and a fresh source port.
	run(func(seq uint64) {
		if seq%2 == 0 {
			send(cEst, probeCEst, seq)
			return
		}
		c, err := dialUDP(clientB, 0)
		if err != nil {
			p.sent[probeCFresh].Add(1)
			p.sendErr[probeCFresh].Add(1)
			return
		}
		send(c, probeCFresh, seq)
		c.Close()
	})
	run(func(seq uint64) { send(d, probeD, seq) })
	run(func(seq uint64) { send(e, probeE, seq) })
	return p
}

func (p *prober) close(t *testing.T) {
	t.Helper()
	close(p.stop)
	p.wg.Wait()
	close(p.errs)
	for err := range p.errs {
		if err != nil {
			t.Errorf("prober: %v", err)
		}
	}
}

// ifaceOf returns the name of the interface holding addr in ns.
func ifaceOf(t *testing.T, ns *netns, addr netip.Addr) string {
	t.Helper()
	for _, l := range strings.Split(ns.run(t, "ip", "-o", "-4", "addr", "show"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && strings.HasPrefix(f[3], addr.String()+"/") {
			return f[1]
		}
	}
	t.Fatalf("[%s] no interface with %v", ns.name, addr)
	return ""
}

// The probe table: counters on C's packets by ct state, evaluated just
// before nfsync's prerouting chain. A separate table, never touched by the
// applier.
const probeTable = "nfsync_it_probe"

func installProbeTable(t *testing.T, ns *netns) {
	t.Helper()
	nftCLI(t, ns, "add", "table", "inet", probeTable)
	nftCLI(t, ns, "add", "chain", "inet", probeTable, "pre", "{ type filter hook prerouting priority -151; policy accept; }")
	for _, st := range []string{"established", "new"} {
		nftCLI(t, ns, "add", "rule", "inet", probeTable, "pre", "ip", "saddr", clientB.String(), "udp", "dport", fmt.Sprint(dpPort),
			"ct", "state", st, "counter", "comment", `"c-`+st+`"`)
	}
}

var probeCounterRE = regexp.MustCompile(`counter packets (\d+) bytes \d+ comment "c-(\w+)"`)

func probeCounters(t *testing.T, ns *netns) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for _, m := range probeCounterRE.FindAllStringSubmatch(nftCLI(t, ns, "list", "chain", "inet", probeTable, "pre"), -1) {
		v, _ := strconv.ParseInt(m[1], 10, 64)
		out[m[2]] = v
	}
	return out
}

func TestDatapathNeverOpensDuringUpdates(t *testing.T) {
	tp := newTopology(t)
	ctx := context.Background()
	cif := ifaceOf(t, tp.client, clientA)
	tp.client.run(t, "ip", "addr", "add", dpAddrE.String()+"/24", "dev", cif)
	installProbeTable(t, tp.server)
	lis := startUDPCounter(t, tp)

	const n = 50000
	common := []netip.Prefix{host(clientB)}
	l1 := slices.Concat(common, pfx("10.99.0.5", "10.99.0.98"), largeV4(n-3, false))
	l2 := slices.Concat(common, pfx("10.99.0.7", "10.99.0.102"), largeV4(n-3, true))
	l0 := l1[1:] // list 1 without C: lets C's flow be established first
	rs0, rs1, rs2 := dpRuleset(l0), dpRuleset(l1), dpRuleset(l2)

	// Per subtest; the whole test stays well under 90s on a Raspberry Pi
	// (the 50k full loads in setup take a few seconds there).
	const budget = 15 * time.Second
	const minUpdates, maxUpdates = 4, 400

	// Alternating two disjoint lists rewrites (nearly) every element; by
	// default that is still an element update, written as a delta (D19:
	// ~50k interval deletes + ~50k adds, C's interval untouched; never a
	// flush + refill of the set the deny rule looks up).
	// Below 5.0 (D21) the default applier never writes to a set in use:
	// every one of these updates rebuilds the deny set staged instead.
	old := rebuildsOnly(t)
	if itKernelRelease != "" {
		old = kernelReleaseMajor(itKernelRelease) < 5
	}
	def := tp.applier(t, nftables.Options{KernelRelease: itKernelRelease})
	mustApply(t, def, rs1)
	mustApply(t, def, rs2)
	expectElementUpdateOn(t, def, old)
	elem := tp.applier(t, nftables.Options{KernelRelease: itKernelRelease})
	full := tp.applier(t, nftables.Options{DisableElementSync: true, KernelRelease: itKernelRelease})
	mustApply(t, elem, rs0) // validates once; Apply is used below

	// Set rebuilds: list 2's deny set has a different size, so every
	// update has to rebuild that set (staging name, then final name; see
	// internal/apply/nftables/replace.go), which is the path that used to
	// create a set and reference it in one transaction.
	rs2Resized := dpRuleset(l2)
	for i := range rs2Resized.Sets {
		if rs2Resized.Sets[i].Name == "list_dp_deny_v4" {
			rs2Resized.Sets[i].Size *= 2
		}
	}
	// Small changes (decisions D17, D22): each update changes a few
	// intervals right at C. In some steps only C's neighbours move (their
	// intervals share boundary keys with C's): a delta. In the others C's
	// covering interval itself changes (its /32 re-added with a new expiry,
	// merged into a /31 or /30 with D's address, split again): the deleted
	// and added intervals overlap, so the set is rebuilt staged (D22; such
	// deltas let single packets from C through on 6.1 and 6.8). C is denied
	// in every state; D only in some (its address is the other half of C's
	// /31).
	expA, expB := time.Now().Add(2*time.Hour), time.Now().Add(3*time.Hour)
	small := func(cover string, exp time.Time, others ...string) *ir.Ruleset {
		rs := dpRuleset(slices.Concat(pfx(cover), pfx(others...), largeV4(n-3, false)))
		for i := range rs.Sets {
			if rs.Sets[i].Name == "list_dp_deny_v4" {
				rs.Sets[i].Expires = map[netip.Prefix]time.Time{netip.MustParsePrefix(cover): exp}
			}
		}
		return rs
	}
	smallSeq := []*ir.Ruleset{
		small("10.99.0.3/32", expA, "10.99.0.4/32", "10.99.0.98/32"),
		small("10.99.0.3/32", expA, "10.99.0.5/32", "10.99.0.102/32"), // neighbours only: delta
		small("10.99.0.3/32", expB, "10.99.0.5/32", "10.99.0.98/32"),  // C's expiry: rebuild
		small("10.99.0.2/31", expB, "10.99.0.4/32", "10.99.0.102/32"), // C's interval merged: rebuild
		small("10.99.0.2/31", expB, "10.99.0.5/32", "10.99.0.98/32"),  // neighbours only: delta
		small("10.99.0.0/30", expA, "10.99.0.4/31", "10.99.0.102/32"), // merged into the /30: rebuild
		// back to the first state: C split out of the /30: rebuild
	}
	var smallDeltas, smallRebuilds atomic.Int64
	elemCheck := func(st nftables.ApplyStats) bool {
		return st.Mode == nftables.ModeElements && st.ElementsWritten >= 2*(n-1) && st.ElementsDeleted >= n-1 &&
			st.RebuiltSets == nil && st.Transactions == 1
	}
	// Full replaces (rules re-added) with the same set properties update the
	// kept deny set by delta in the swap transaction; with a resized set it
	// is rebuilt under a staging name.
	fullCheck := func(txs int, rebuilt bool) func(st nftables.ApplyStats) bool {
		return func(st nftables.ApplyStats) bool {
			ok := st.Mode == nftables.ModeFull && st.ElementsWritten >= n && st.Transactions == txs
			if rebuilt {
				return ok && slices.Equal(st.RebuiltSets, []string{"list_dp_deny_v4"})
			}
			return ok && st.RebuiltSets == nil && st.ElementsDeleted >= n-1
		}
	}
	type subtest struct {
		name     string
		a        *nftables.Applier
		initMode string        // mode of the apply that first denies C
		seq      []*ir.Ruleset // update i applies seq[i%len]; the last one first denies C
		check    func(nftables.ApplyStats) bool
		want     string // what check wants, for the error message
		max      int    // most updates
	}
	subtests := []subtest{
		{"element updates", elem, nftables.ModeElements, []*ir.Ruleset{rs2, rs1}, elemCheck, "elements by delta, ~100k intervals written, 1 transaction", maxUpdates},
		{"full replaces", full, nftables.ModeFull, []*ir.Ruleset{rs2, rs1}, fullCheck(1, false), "full, kept set updated by delta, 1 transaction", maxUpdates},
		{"full replaces rebuilding the set", full, nftables.ModeFull, []*ir.Ruleset{rs2Resized, rs1}, fullCheck(4, true), "full, set rebuilt, 4 transactions", maxUpdates},
		{"small deltas", tp.applier(t, nftables.Options{KernelRelease: itKernelRelease}), nftables.ModeFull, smallSeq, func(st nftables.ApplyStats) bool {
			switch {
			case st.Mode == nftables.ModeElements && st.RebuiltSets == nil && st.ElementsWritten <= 6 && st.Transactions == 1:
				smallDeltas.Add(1)
				return true
			case st.Mode == nftables.ModeFull && slices.Equal(st.RebuiltSets, []string{"list_dp_deny_v4"}) && st.Transactions == 4 &&
				strings.Contains(st.Reason, "overlap (D22)"):
				smallRebuilds.Add(1)
				return true
			}
			return false
		}, "elements by delta (<= 6 intervals, 1 transaction), or the set rebuilt where C's interval changes (D22)", 10 * maxUpdates},
	}
	if old {
		// Every update that changes the deny set's elements rebuilds it.
		rebuilt := fullCheck(4, true)
		for i := range subtests {
			if subtests[i].name != "full replaces rebuilding the set" {
				subtests[i].initMode, subtests[i].check = nftables.ModeFull, rebuilt
				subtests[i].want = "kernel < 5.0: full, deny set rebuilt staged, 4 transactions"
			}
		}
		t.Logf("kernel < 5.0: element changes rebuild the set staged (spec D21)")
	}
	for _, tc := range subtests {
		t.Run(tc.name, func(t *testing.T) {
			// C not denied yet: establish the flows (echoed by the listener).
			if err := elem.Apply(ctx, rs0); err != nil {
				t.Fatal(err)
			}
			var cEst, d, e *net.UDPConn
			if err := tp.client.do(func() (err error) {
				if cEst, err = dialUDP(clientB, 0); err != nil {
					return err
				}
				if d, err = dialUDP(clientA, 0); err != nil {
					return err
				}
				e, err = dialUDP(dpAddrE, 0)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			defer cEst.Close()
			defer d.Close()
			defer e.Close()
			for _, w := range []struct {
				c  *net.UDPConn
				id int
			}{{cEst, probeCEst}, {d, probeD}, {e, probeE}} {
				if err := warmUp(w.c, w.id); err != nil {
					t.Fatalf("warm-up %s: %v (path through the firewall broken)", probeNames[w.id], err)
				}
			}

			// Deny C, then probe while cycling through the lists.
			if err := tc.a.Apply(ctx, tc.seq[len(tc.seq)-1]); err != nil {
				t.Fatal(err)
			}
			if st := tc.a.LastApplyStats(); st.Mode != tc.initMode {
				t.Fatalf("initial deny: mode %q (%s), want %q", st.Mode, st.Reason, tc.initMode)
			}
			lis.phase.Store(0)
			before := lis.snapshot()
			ctBefore := probeCounters(t, tp.server)
			p := startProbers(t, tp, cEst, d, e)

			var durs, reads []time.Duration
			overlapD, overlapE := 0, 0
			start := time.Now()
			for i := 0; i < tc.max && (i < minUpdates || time.Since(start) < budget); i++ {
				rs := tc.seq[i%len(tc.seq)]
				pre := lis.snapshot()
				lis.phase.Store(int64(i)*2 + 1)
				err := tc.a.Apply(ctx, rs)
				lis.phase.Store(int64(i)*2 + 2)
				post := lis.snapshot()
				if err != nil {
					p.close(t)
					t.Fatalf("update %d: %v", i, err)
				}
				st := tc.a.LastApplyStats()
				if !tc.check(st) {
					p.close(t)
					t.Fatalf("update %d: stats %+v, want %s", i, st, tc.want)
				}
				durs = append(durs, st.Duration)
				reads = append(reads, st.ReadDuration)
				if post[probeD] > pre[probeD] {
					overlapD++
				}
				if post[probeE] > pre[probeE] {
					overlapE++
				}
			}
			elapsed := time.Since(start)
			time.Sleep(300 * time.Millisecond) // probes still in flight
			p.close(t)
			time.Sleep(200 * time.Millisecond)
			after := lis.snapshot()
			ctAfter := probeCounters(t, tp.server)
			updates := len(durs)

			cDelivered := after[probeCEst] - before[probeCEst] + after[probeCFresh] - before[probeCFresh]
			lines := []string{fmt.Sprintf("  C delivered %d (must be 0)", cDelivered)}
			for id := range numProbes {
				sent, got := p.sent[id].Load(), after[id]-before[id]
				lines = append(lines, fmt.Sprintf("  %-34s sent %7d (%d send errors), delivered %7d (%.1f%%)",
					probeNames[id], sent, p.sendErr[id].Load(), got, 100*float64(got)/float64(max(sent, 1))))
			}
			slices.Sort(durs)
			var sum, rsum time.Duration
			for i := range durs {
				sum += durs[i]
				rsum += reads[i]
			}
			ms := func(d time.Duration) time.Duration { return d.Round(100 * time.Microsecond) }
			t.Logf("%d updates (%s, cycling through %d lists of %d elements) in %v; apply min/median/max %v/%v/%v, mean %v (mean read %v)\n"+
				"%s\n  D arrivals during %d/%d Apply calls, E during %d/%d\n"+
				"  C packets seen by the probe chain (before nfsync's hook): ct established %d, ct new %d; other/garbled datagrams at listener: %d",
				updates, tc.name, len(tc.seq), n, ms(elapsed), ms(durs[0]), ms(durs[len(durs)/2]), ms(durs[len(durs)-1]), ms(sum/time.Duration(updates)),
				ms(rsum/time.Duration(updates)), strings.Join(lines, "\n"), overlapD, updates, overlapE, updates,
				ctAfter["established"]-ctBefore["established"], ctAfter["new"]-ctBefore["new"], lis.wrong.Load())

			// The invariant: C is denied in every committed state.
			if c := after[probeCEst] - before[probeCEst] + after[probeCFresh] - before[probeCFresh]; c != 0 {
				t.Errorf("DATAPATH SAW A STATE WITHOUT C: %d packet(s) from the always-denied address %v reached the listener; first: %v",
					c, clientB, lis.firstC.Load())
			}
			// The probes were really running and really evaluated.
			if got := ctAfter["established"] - ctBefore["established"]; got < p.sent[probeCEst].Load()/2 {
				t.Errorf("only %d of %d packets on C's established flow were seen in ct state established", got, p.sent[probeCEst].Load())
			}
			if got := ctAfter["new"] - ctBefore["new"]; got < p.sent[probeCFresh].Load()/2 {
				t.Errorf("only %d of %d fresh-port packets from C were seen in ct state new", got, p.sent[probeCFresh].Load())
			}
			for _, id := range []int{probeD, probeE} {
				sent, got := p.sent[id].Load(), after[id]-before[id]
				if sent < 1000 || got*4 < sent {
					t.Errorf("%s: %d of %d delivered; want at least a quarter (the probe or listener is not working)", probeNames[id], got, sent)
				}
			}
			if overlapD == 0 {
				t.Errorf("no D packet arrived during any of the %d Apply calls: probing did not overlap the updates", updates)
			}
		})
	}
	if !old {
		t.Logf("small deltas: %d updates by delta, %d set rebuilds (D22)", smallDeltas.Load(), smallRebuilds.Load())
		if smallDeltas.Load() == 0 || smallRebuilds.Load() == 0 {
			t.Errorf("small deltas: %d deltas, %d rebuilds: the sequence should exercise both", smallDeltas.Load(), smallRebuilds.Load())
		}
	}
}
