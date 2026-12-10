package revoke

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/render"
	"golang.org/x/sys/unix"
)

func pfxs(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		p, ok := parsePrefix(s)
		if !ok {
			panic(s)
		}
		out = append(out, p)
	}
	return out
}

func list(ss ...string) lists.List { return lists.Normalize(pfxs(ss...)) }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestPrefixSet(t *testing.T) {
	s := newPrefixSet(pfxs("10.0.0.0/8", "10.1.0.0/16", "192.0.2.7", "2001:db8::/32", "::ffff:198.51.100.0/120"))
	cases := map[string]bool{
		"10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false, "9.255.255.255": false,
		"192.0.2.7": true, "192.0.2.6": false, "192.0.2.8": false,
		"2001:db8::1": true, "2001:db9::": false, "::1": false,
		"198.51.100.200": true, "::ffff:192.0.2.7": true, "::ffff:192.0.2.8": false,
	}
	for a, want := range cases {
		if got := s.contains(addr(a)); got != want {
			t.Errorf("contains(%s) = %v, want %v", a, got, want)
		}
	}
	if s.len() != 4 {
		t.Errorf("len %d, want 4 (contained /16 dropped): %v %v", s.len(), s.v4, s.v6)
	}
	var empty prefixSet
	if empty.contains(addr("1.2.3.4")) {
		t.Error("empty set contains")
	}
}

// view builds a one-policy view on tcp/443 plus a safe-list entry for
// tcp/22 and tcp/443 from 192.0.2.0/24.
func view(mode string, allow, deny []string, st render.PolicyState, ls map[string]lists.List) *View {
	return &View{
		SafeList: []config.SafeEntry{{Name: "mgmt", Proto: "tcp", Ports: []config.PortRange{{From: 22, To: 22}, {From: 443, To: 443}},
			Sources: []string{"192.0.2.0/24"}}},
		Policies: []PolicyView{{Policy: config.Policy{Name: "web", Mode: mode, Allow: allow, Deny: deny,
			Ports: config.Ports{TCP: []config.PortRange{{From: 443, To: 443}}}}, State: st}},
		Lists: ls,
	}
}

func TestVerdict(t *testing.T) {
	ls := map[string]lists.List{"bad": list("203.0.113.0/24"), "good": list("198.51.100.0/24", "203.0.113.5")}
	e := newEvaluator(view(config.PolicyAllowListed, []string{"good"}, []string{"bad"}, render.Enforcing, ls))
	cases := []struct {
		src   string
		proto uint8
		port  uint16
		want  Verdict
	}{
		{"203.0.113.5", ProtoTCP, 443, Drop},     // deny beats allow
		{"198.51.100.9", ProtoTCP, 443, Accept},  // allow
		{"100.64.0.1", ProtoTCP, 443, Drop},      // allow_listed default
		{"192.0.2.1", ProtoTCP, 443, Safe},       // safe list first
		{"192.0.2.1", ProtoUDP, 443, NoPolicy},   // safe entry is tcp only; no udp policy
		{"203.0.113.5", ProtoTCP, 444, NoPolicy}, // other port
		{"203.0.113.5", ProtoUDP, 443, NoPolicy}, // policy is tcp only
	}
	for _, c := range cases {
		if got, _ := e.verdict(addr(c.src), c.proto, c.port); got != c.want {
			t.Errorf("%s %d/%d: %v, want %v", c.src, c.proto, c.port, got, c.want)
		}
	}
	dl := newEvaluator(view(config.PolicyDenyListed, nil, []string{"bad"}, render.Enforcing, ls))
	if v, _ := dl.verdict(addr("100.64.0.1"), ProtoTCP, 443); v != Accept {
		t.Errorf("deny_listed default: %v", v)
	}
	fc := newEvaluator(view(config.PolicyDenyListed, nil, []string{"bad"}, render.FailedClosed, ls))
	if v, _ := fc.verdict(addr("100.64.0.1"), ProtoTCP, 443); v != Drop {
		t.Errorf("failed closed: %v", v)
	}
	fcn := newEvaluator(view(config.PolicyDenyListed, nil, []string{"bad"}, render.FailedClosedNew, ls))
	if v, _ := fcn.verdict(addr("100.64.0.1"), ProtoTCP, 443); v != Accept {
		t.Errorf("failed closed (new only): %v; existing flows are still accepted", v)
	}
	fo := newEvaluator(view(config.PolicyAllowListed, []string{"good"}, []string{"bad"}, render.FailedOpen, ls))
	if v, _ := fo.verdict(addr("203.0.113.5"), ProtoTCP, 443); v != Accept {
		t.Errorf("failed open: %v", v)
	}
}

func TestNewlyBlocked(t *testing.T) {
	type tc struct {
		name     string
		old, new *View
		src      string
		want     bool
	}
	L := func(kv ...any) map[string]lists.List {
		m := map[string]lists.List{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1].(lists.List)
		}
		return m
	}
	en := render.Enforcing
	cases := []tc{
		{"deny add", view("deny_listed", nil, []string{"d"}, en, L("d", list("203.0.113.0/24"))),
			view("deny_listed", nil, []string{"d"}, en, L("d", list("203.0.113.0/24", "100.64.0.9"))), "100.64.0.9", true},
		{"deny unchanged", view("deny_listed", nil, []string{"d"}, en, L("d", list("203.0.113.0/24"))),
			view("deny_listed", nil, []string{"d"}, en, L("d", list("203.0.113.0/24", "100.64.0.9"))), "203.0.113.1", false},
		{"bystander", view("deny_listed", nil, []string{"d"}, en, L("d", list())),
			view("deny_listed", nil, []string{"d"}, en, L("d", list("100.64.0.9"))), "100.64.0.10", false},
		{"allow removed, allow_listed", view("allow_listed", []string{"a"}, nil, en, L("a", list("100.64.0.0/24"))),
			view("allow_listed", []string{"a"}, nil, en, L("a", list("100.64.0.0/25"))), "100.64.0.200", true},
		{"allow split keeps half", view("allow_listed", []string{"a"}, nil, en, L("a", list("100.64.0.0/24"))),
			view("allow_listed", []string{"a"}, nil, en, L("a", list("100.64.0.0/25"))), "100.64.0.100", false},
		{"allow removed, deny_listed", view("deny_listed", []string{"a"}, nil, en, L("a", list("100.64.0.0/24"))),
			view("deny_listed", []string{"a"}, nil, en, L("a", list())), "100.64.0.1", false},
		{"allow removed, deny_listed, deny beats allow anyway", view("deny_listed", []string{"a"}, []string{"d"}, en, L("a", list("100.64.0.1"), "d", list("100.64.0.0/16"))),
			view("deny_listed", []string{"a"}, []string{"d"}, en, L("a", list(), "d", list("100.64.0.0/16"))), "100.64.0.1", false},
		{"safe list never", view("deny_listed", nil, []string{"d"}, en, L("d", list())),
			view("deny_listed", nil, []string{"d"}, en, L("d", list("192.0.2.0/24"))), "192.0.2.9", false},
		{"failed closed", view("deny_listed", nil, []string{"d"}, en, L("d", list())),
			view("deny_listed", nil, []string{"d"}, render.FailedClosed, L("d", list())), "100.64.0.1", true},
		{"failed open", view("allow_listed", []string{"a"}, nil, en, L("a", list("100.64.0.1"))),
			view("allow_listed", []string{"a"}, nil, render.FailedOpen, L("a", list("100.64.0.1"))), "100.64.0.2", false},
		{"recovery from failed open", view("deny_listed", nil, []string{"d"}, render.FailedOpen, L("d", list("100.64.0.1"))),
			view("deny_listed", nil, []string{"d"}, en, L("d", list("100.64.0.1"))), "100.64.0.1", true},
		{"new policy on a port", &View{},
			view("allow_listed", []string{"a"}, nil, en, L("a", list())), "100.64.0.1", true},
		{"was already dropped", view("allow_listed", []string{"a"}, nil, en, L("a", list())),
			view("allow_listed", []string{"a"}, []string{"a"}, en, L("a", list())), "100.64.0.1", false},
	}
	for _, c := range cases {
		got, _ := newlyBlocked(newEvaluator(c.old), newEvaluator(c.new), addr(c.src), ProtoTCP, 443)
		if got != c.want {
			t.Errorf("%s: newlyBlocked(%s) = %v, want %v", c.name, c.src, got, c.want)
		}
	}
	if got, _ := newlyBlocked(nil, newEvaluator(view("allow_listed", nil, nil, en, nil)), addr("1.2.3.4"), ProtoTCP, 443); got {
		t.Error("revoked with no previous state")
	}
}

func TestEffectiveMethods(t *testing.T) {
	all := config.AllRevocationMethods
	f := false
	cases := []struct {
		local []string
		rv    *config.Revocation
		want  []string
	}{
		{all, nil, []string{"rules", "conntrack", "sockets"}},
		{all, &config.Revocation{Methods: []string{"rules", "conntrack"}}, []string{"rules", "conntrack"}},
		{[]string{"rules", "conntrack"}, &config.Revocation{Methods: []string{"sockets", "conntrack"}}, []string{"conntrack"}},
		{[]string{"rules"}, nil, []string{"rules"}},
		{all, &config.Revocation{DropEstablished: &f}, []string{"rules"}},
	}
	for _, c := range cases {
		if got := EffectiveMethods(c.local, c.rv); !slices.Equal(got, c.want) {
			t.Errorf("EffectiveMethods(%v, %+v) = %v, want %v", c.local, c.rv, got, c.want)
		}
	}
}

// Fakes.

type fakeCT struct {
	flows   []Flow
	deleted []Flow
	gone    map[netip.AddrPort]bool
}

func (f *fakeCT) Dump() ([]Flow, error) { return f.flows, nil }
func (f *fakeCT) Delete(fl Flow) error {
	if f.gone[fl.OrigSrc] {
		return errGone
	}
	f.deleted = append(f.deleted, fl)
	return nil
}
func (f *fakeCT) Close() error { return nil }

type fakeSK struct {
	socks     []Socket
	destroyed []Socket
}

func (f *fakeSK) Dump() ([]Socket, error) { return f.socks, nil }
func (f *fakeSK) Destroy(s Socket) error  { f.destroyed = append(f.destroyed, s); return nil }
func (f *fakeSK) Close() error            { return nil }

var server = addr("10.99.0.1")

func ap(a string, port uint16) netip.AddrPort { return netip.AddrPortFrom(addr(a), port) }

// inbound is a conntrack entry from src:40000 to server:port.
func inbound(src string, port uint16) Flow {
	return Flow{Proto: ProtoTCP, OrigSrc: ap(src, 40000), OrigDst: netip.AddrPortFrom(server, port),
		ReplySrc: netip.AddrPortFrom(server, port), ReplyDst: ap(src, 40000)}
}

func accepted(src string, port uint16, inode uint32) Socket {
	return Socket{Family: unix.AF_INET, Proto: ProtoTCP, State: TCPEstablished,
		Local: netip.AddrPortFrom(server, port), Remote: ap(src, 40000), Inode: inode}
}

func listener(port uint16) Socket {
	return Socket{Family: unix.AF_INET6, Proto: ProtoTCP, State: TCPListen, Local: ap("::", port), Remote: ap("::", 0), Inode: 1}
}

type harness struct {
	ct  *fakeCT
	sk  *fakeSK
	rev *Revoker
}

func newHarness(settings config.RevocationConfig, sockOK bool) *harness {
	h := &harness{ct: &fakeCT{}, sk: &fakeSK{}}
	sockProbe := func() error { return nil }
	if !sockOK {
		sockProbe = func() error { return errors.New("EOPNOTSUPP") }
	}
	h.rev = New(Options{Settings: settings, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), System: System{
		OpenConntrack:  func() (Conntrack, error) { return h.ct, nil },
		OpenSockets:    func() (Sockets, error) { return h.sk, nil },
		LocalAddrs:     func() ([]netip.Addr, error) { return []netip.Addr{server, addr("127.0.0.1"), addr("::1")}, nil },
		OwnInodes:      func() (map[uint32]bool, error) { return map[uint32]bool{999: true}, nil },
		ProbeConntrack: func() error { return nil },
		ProbeSockets:   sockProbe,
	}})
	return h
}

func denyViews(added ...string) (old, new *View) {
	old = view(config.PolicyDenyListed, nil, []string{"d"}, render.Enforcing, map[string]lists.List{"d": list("203.0.113.0/24")})
	new = view(config.PolicyDenyListed, nil, []string{"d"}, render.Enforcing,
		map[string]lists.List{"d": list(append([]string{"203.0.113.0/24"}, added...)...)})
	return old, new
}

func TestRunKillsRevokedFlowsOnly(t *testing.T) {
	h := newHarness(config.RevocationConfig{}, true)
	h.ct.flows = []Flow{
		inbound("100.64.0.9", 443),  // revoked
		inbound("100.64.0.10", 443), // bystander
		inbound("100.64.0.9", 8080), // other port, no policy
		inbound("192.0.2.9", 443),   // revoked IP but safe-listed (192.0.2.0/24 is in the new deny list)
		// Outbound from this host to a revoked address (e.g. the agent's own
		// source connection): original source is local.
		{Proto: ProtoTCP, OrigSrc: netip.AddrPortFrom(server, 443), OrigDst: ap("100.64.0.9", 443),
			ReplySrc: ap("100.64.0.9", 443), ReplyDst: netip.AddrPortFrom(server, 443)},
		// Not to a local address (forwarded).
		{Proto: ProtoTCP, OrigSrc: ap("100.64.0.9", 1), OrigDst: ap("172.17.0.2", 443)},
		// ICMP.
		{Proto: 1, OrigSrc: ap("100.64.0.9", 0), OrigDst: netip.AddrPortFrom(server, 0)},
	}
	h.sk.socks = []Socket{
		listener(443),
		accepted("100.64.0.9", 443, 10),  // revoked
		accepted("100.64.0.10", 443, 11), // bystander
		accepted("100.64.0.9", 443, 999), // our own socket
		{Family: unix.AF_INET6, Proto: ProtoTCP, State: TCPEstablished, // v4-mapped on a dual-stack listener
			Local: ap("::ffff:10.99.0.1", 443), Remote: ap("::ffff:100.64.0.9", 40001), Inode: 12},
		{Family: unix.AF_INET, Proto: ProtoTCP, State: TCPTimeWait, Local: netip.AddrPortFrom(server, 443), Remote: ap("100.64.0.9", 40002)},
		// Outbound connection whose ephemeral port has no listener.
		{Family: unix.AF_INET, Proto: ProtoTCP, State: TCPEstablished, Local: netip.AddrPortFrom(server, 443),
			Remote: ap("100.64.0.9", 80), Inode: 13},
	}
	// Socket list order: the outbound one shares local port 443, which
	// has a listener; make it a distinct port to model a real outbound.
	h.sk.socks[len(h.sk.socks)-1].Local = netip.AddrPortFrom(server, 5555)

	old, new := denyViews("100.64.0.9", "192.0.2.0/24")
	run := h.rev.Run(context.Background(), old, new, TriggerApply)
	if run == nil {
		t.Fatal("no run")
	}
	if len(h.ct.deleted) != 1 || h.ct.deleted[0].OrigSrc != ap("100.64.0.9", 40000) || h.ct.deleted[0].OrigDst.Port() != 443 {
		t.Errorf("deleted flows %+v", h.ct.deleted)
	}
	var killed []uint32
	for _, s := range h.sk.destroyed {
		killed = append(killed, s.Inode)
	}
	if !slices.Equal(killed, []uint32{10, 12}) {
		t.Errorf("destroyed sockets (inodes) %v, want [10 12]", killed)
	}
	if run.FlowsKilled != 1 || run.SocketsKilled != 2 || len(run.Policies) != 1 || run.Policies[0].Skipped != "" ||
		run.ConntrackEntries != 7 || len(run.Errors) != 0 {
		t.Errorf("run %+v", run)
	}
}

func TestRunLimits(t *testing.T) {
	mk := func(n int) []Flow {
		var fs []Flow
		for i := range n {
			fs = append(fs, inbound(netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}).String(), 443))
		}
		return fs
	}
	old, new := denyViews("100.64.0.0/16")
	new.Policies[0].Policy.Revocation = &config.Revocation{MaxKills: 3}

	h := newHarness(config.RevocationConfig{}, true)
	h.ct.flows = mk(4)
	run := h.rev.Run(context.Background(), old, new, TriggerApply)
	if len(h.ct.deleted) != 0 || run.Policies[0].Skipped != "max_kills" || run.Policies[0].Limit != 3 || run.Policies[0].Flows != 4 {
		t.Errorf("over max_kills: deleted %d, run %+v", len(h.ct.deleted), run.Policies)
	}
	h.ct.flows = mk(3)
	run = h.rev.Run(context.Background(), old, new, TriggerApply)
	if len(h.ct.deleted) != 3 || run.Policies[0].Skipped != "" {
		t.Errorf("at max_kills: deleted %d, run %+v", len(h.ct.deleted), run.Policies)
	}

	// Percentage of the conntrack table: 150 of 300 entries (50% > 20%,
	// above the floor of 100) is skipped; 90 of 300 is under the floor.
	new.Policies[0].Policy.Revocation = nil
	h = newHarness(config.RevocationConfig{}, true)
	other := make([]Flow, 150)
	for i := range other {
		other[i] = inbound("198.18.0.1", 9)
	}
	h.ct.flows = append(mk(150), other...)
	run = h.rev.Run(context.Background(), old, new, TriggerApply)
	if len(h.ct.deleted) != 0 || run.Policies[0].Skipped != "max_conntrack_percent" || run.Policies[0].Limit != 100 {
		t.Errorf("over percent: deleted %d, run %+v", len(h.ct.deleted), run.Policies)
	}
	h.ct.flows = append(mk(90), append(other, other...)...)
	run = h.rev.Run(context.Background(), old, new, TriggerApply)
	if len(h.ct.deleted) != 90 || run.Policies[0].Skipped != "" {
		t.Errorf("under floor: deleted %d, run %+v", len(h.ct.deleted), run.Policies)
	}
	// Percent limit disabled locally.
	h = newHarness(config.RevocationConfig{MaxConntrackPercent: new0()}, true)
	h.ct.flows = append(mk(150), other...)
	if run = h.rev.Run(context.Background(), old, new, TriggerApply); len(h.ct.deleted) != 150 {
		t.Errorf("percent disabled: deleted %d, run %+v", len(h.ct.deleted), run.Policies)
	}
}

func new0() *int { z := 0; return &z }

func TestRunMethodsAndSettings(t *testing.T) {
	old, new := denyViews("100.64.0.9")
	setup := func(settings config.RevocationConfig, sockOK bool, rv *config.Revocation) (*harness, *View) {
		h := newHarness(settings, sockOK)
		h.ct.flows = []Flow{inbound("100.64.0.9", 443)}
		h.sk.socks = []Socket{listener(443), accepted("100.64.0.9", 443, 10)}
		n := *new
		n.Policies = slices.Clone(new.Policies)
		n.Policies[0].Policy.Revocation = rv
		return h, &n
	}
	f := false
	cases := []struct {
		name      string
		settings  config.RevocationConfig
		sockOK    bool
		rv        *config.Revocation
		ct, sk    int
		wantNoRun bool
	}{
		{"defaults", config.RevocationConfig{}, true, nil, 1, 1, false},
		{"sockets unsupported", config.RevocationConfig{}, false, nil, 1, 0, false},
		{"local narrows", config.RevocationConfig{Methods: []string{"rules", "conntrack"}}, true, nil, 1, 0, false},
		{"remote cannot widen", config.RevocationConfig{Methods: []string{"rules", "conntrack"}}, true,
			&config.Revocation{Methods: []string{"sockets"}}, 0, 0, true},
		{"remote narrows", config.RevocationConfig{}, true, &config.Revocation{Methods: []string{"sockets"}}, 0, 1, false},
		{"drop_established false", config.RevocationConfig{}, true, &config.Revocation{DropEstablished: &f}, 0, 0, true},
		{"disabled", config.RevocationConfig{Enabled: &f}, true, nil, 0, 0, true},
	}
	for _, c := range cases {
		h, n := setup(c.settings, c.sockOK, c.rv)
		run := h.rev.Run(context.Background(), old, n, TriggerApply)
		if (run == nil) != c.wantNoRun || len(h.ct.deleted) != c.ct || len(h.sk.destroyed) != c.sk {
			t.Errorf("%s: run %v, deleted %d, destroyed %d; want %d, %d", c.name, run != nil, len(h.ct.deleted), len(h.sk.destroyed), c.ct, c.sk)
		}
	}
	// No previous state: nothing to revoke, kernel untouched.
	h, n := setup(config.RevocationConfig{}, true, nil)
	if run := h.rev.Run(context.Background(), nil, n, TriggerApply); run != nil || len(h.ct.deleted) != 0 {
		t.Error("revoked without a previous state")
	}
}

func TestRunFailedClosedAndGone(t *testing.T) {
	h := newHarness(config.RevocationConfig{}, false)
	h.ct.flows = []Flow{inbound("100.64.0.1", 443), inbound("100.64.0.2", 443), inbound("192.0.2.1", 443)}
	h.ct.gone = map[netip.AddrPort]bool{ap("100.64.0.2", 40000): true}
	old := view(config.PolicyDenyListed, nil, []string{"d"}, render.Enforcing, map[string]lists.List{"d": list()})
	new := view(config.PolicyDenyListed, nil, []string{"d"}, render.FailedClosed, map[string]lists.List{"d": list()})
	run := h.rev.Run(context.Background(), old, new, TriggerStaleness)
	if run.FlowsKilled != 1 || run.Policies[0].Flows != 2 || len(run.Errors) != 0 || run.Trigger != TriggerStaleness {
		t.Errorf("run %+v", run)
	}
}

func TestStatusReportsProbe(t *testing.T) {
	h := newHarness(config.RevocationConfig{}, false)
	st := h.rev.Status()
	if !st.Enabled || !st.Conntrack.Supported || st.Sockets.Supported || st.Sockets.Detail == "" {
		t.Errorf("status %+v", st)
	}
	f := false
	h = newHarness(config.RevocationConfig{Enabled: &f}, true)
	if st := h.rev.Status(); st.Enabled || st.Conntrack.Supported {
		t.Errorf("disabled status %+v", st)
	}
}

func TestDiagEncoding(t *testing.T) {
	s := Socket{Family: unix.AF_INET6, Proto: ProtoTCP, Local: ap("::ffff:10.0.0.1", 443),
		Remote: ap("2001:db8::7", 51000), IfIdx: 3, Cookie: [2]uint32{7, 9}}
	req := marshalReq(s.Family, s.Proto, allStates, &s)
	if len(req) != sizeofReqV2 || req[0] != unix.AF_INET6 || req[1] != ProtoTCP {
		t.Fatalf("req header % x", req[:8])
	}
	// An inet_diag_msg has the same sockid at offset 4 instead of 8.
	msg := make([]byte, sizeofDiagMsg)
	msg[0], msg[1] = unix.AF_INET6, TCPEstablished
	copy(msg[4:], req[8:])
	msg[sizeofDiagMsg-4] = 42 // inode (little endian on test hosts)
	got, err := parseDiagMsg(msg, ProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	if got.Local != s.Local || got.Remote != s.Remote || got.IfIdx != 3 || got.Cookie != s.Cookie || got.State != TCPEstablished {
		t.Errorf("round trip %+v, want %+v", got, s)
	}
	v4 := Socket{Family: unix.AF_INET, Local: ap("10.0.0.1", 1), Remote: ap("10.0.0.2", 2)}
	req = marshalReq(unix.AF_INET, ProtoTCP, allStates, &v4)
	if string(req[12:16]) != "\x0a\x00\x00\x01" || string(req[28:32]) != "\x0a\x00\x00\x02" || req[8] != 0 || req[9] != 1 {
		t.Errorf("v4 sockid % x", req[8:56])
	}
	if _, err := parseDiagMsg(msg[:10], ProtoTCP); err == nil {
		t.Error("short message accepted")
	}
}

// TestSafeSourceParsedLikeRenderer: a safe-list source the renderer
// accepts (surrounding space, host bits) must protect its flows here too,
// or revocation would kill e.g. the operator's SSH session.
func TestSafeSourceParsedLikeRenderer(t *testing.T) {
	for _, src := range []string{" 192.0.2.0/24 ", "192.0.2.7/24", " 192.0.2.9", "::ffff:192.0.2.9"} {
		v := view(config.PolicyAllowListed, nil, nil, render.Enforcing, map[string]lists.List{})
		v.SafeList[0].Sources = []string{src}
		if got, _ := newEvaluator(v).verdict(addr("192.0.2.9"), ProtoTCP, 443); got != Safe {
			t.Errorf("source %q: verdict %v, want safe", src, got)
		}
	}
}
