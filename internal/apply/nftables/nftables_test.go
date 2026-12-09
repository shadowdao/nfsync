package nftables

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// sampleRuleset follows the layout documented in package ir.
func sampleRuleset() *ir.Ruleset {
	return &ir.Ruleset{
		Table: "nfsync",
		Sets: []ir.Set{
			{Name: "safe_ssh_v4", Family: ir.IPv4, Size: 1024, Elements: pfx("10.0.0.0/8", "192.0.2.10/32")},
			{Name: "safe_ssh_v6", Family: ir.IPv6, Size: 1024, Elements: pfx("2001:db8:1::/48")},
			{Name: "list_bad_v4", Family: ir.IPv4, Size: 1024, Elements: pfx("0.0.0.0/8", "203.0.113.0/24", "255.255.255.255/32")},
			{Name: "list_bad_v6", Family: ir.IPv6, Size: 1024},
		},
		Chains: []ir.Chain{
			{Name: "prerouting", Hook: "prerouting", Priority: -150, Policy: ir.Accept, Rules: []ir.Rule{
				{Match: ir.Match{FibDaddrLocal: true}, Verdict: ir.Jump, Target: "inbound"},
			}},
			{Name: "inbound", Rules: []ir.Rule{
				{Match: ir.Match{IIF: "lo"}, Verdict: ir.Accept},
				{Match: ir.Match{L4Proto: ir.ICMPv6, ICMPTypes: []string{"packet-too-big", "nd-neighbor-solicit"}}, Verdict: ir.Accept, Comment: "essential:icmpv6"},
				{Match: ir.Match{L4Proto: ir.ICMP, ICMPTypes: []string{"time-exceeded"}}, Verdict: ir.Accept},
				{Match: ir.Match{NFProto: ir.IPv4, L4Proto: ir.UDP, SPorts: []ir.PortRange{{From: 67, To: 67}}, DPorts: []ir.PortRange{{From: 68, To: 68}}}, Verdict: ir.Accept},
				{Match: ir.Match{SrcSet: "safe_ssh_v4", L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: 22, To: 22}}}, Verdict: ir.Accept, Counter: true, Comment: "safe:ssh"},
				{Match: ir.Match{SrcSet: "safe_ssh_v6", L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: 22, To: 22}}}, Verdict: ir.Accept, Counter: true, Comment: "safe:ssh"},
				{Match: ir.Match{CtDirectionOriginal: true, L4Proto: ir.TCP, DPorts: []ir.PortRange{{From: 80, To: 80}, {From: 443, To: 443}, {From: 8000, To: 8100}}}, Verdict: ir.Jump, Target: "pol_web"},
				{Match: ir.Match{CtDirectionOriginal: true, L4Proto: ir.UDP, DPorts: []ir.PortRange{{From: 5000, To: 5010}}}, Verdict: ir.Jump, Target: "pol_web"},
				{Match: ir.Match{CtStates: []string{"established", "related"}}, Verdict: ir.Accept},
				{Match: ir.Match{FibDaddrLocal: true}, Verdict: ir.Drop, Counter: true, Comment: "default_inbound:drop"},
			}},
			{Name: "pol_web", Rules: []ir.Rule{
				{Match: ir.Match{SrcSet: "list_bad_v4"}, Verdict: ir.Drop, Counter: true},
				{Match: ir.Match{SrcSet: "list_bad_v6"}, Verdict: ir.Drop, Counter: true},
				{Verdict: ir.Accept, Counter: true, Comment: "policy:web default accept"},
			}},
		},
	}
}

func TestPrefixesToElementsMatchesNft(t *testing.T) {
	// Expected values from `nft --debug=netlink` (nftables 1.1.3) for
	// elements = { 10.0.0.0/8, 192.168.1.0/24, 255.255.255.255/32 }.
	got := prefixesToElements(pfx("192.168.1.0/24", "255.255.255.255/32", "10.0.0.0/8"), nil, time.Time{})
	want := []nft.SetElement{
		{Key: []byte{0, 0, 0, 0}, IntervalEnd: true},
		{Key: []byte{10, 0, 0, 0}},
		{Key: []byte{11, 0, 0, 0}, IntervalEnd: true},
		{Key: []byte{192, 168, 1, 0}},
		{Key: []byte{192, 168, 2, 0}, IntervalEnd: true},
		{Key: []byte{255, 255, 255, 255}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	// 0.0.0.0/0: a single open start element, no leading end marker.
	if got := prefixesToElements(pfx("0.0.0.0/0"), nil, time.Time{}); !reflect.DeepEqual(got, []nft.SetElement{{Key: []byte{0, 0, 0, 0}}}) {
		t.Fatalf("0.0.0.0/0: got %v", got)
	}
	if got := prefixesToElements(nil, nil, time.Time{}); got != nil {
		t.Fatalf("empty: got %v", got)
	}
}

func TestIntervalRoundTrip(t *testing.T) {
	cases := [][]netip.Prefix{
		pfx("0.0.0.0/0"),
		pfx("::/0"),
		pfx("0.0.0.0/32", "255.255.255.255/32"),
		pfx("10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24"), // adjacent, unmerged
		pfx("2001:db8::/32", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120", "::1/128"),
		pfx("1.2.3.4/32", "128.0.0.0/1"),
	}
	r := rand.New(rand.NewPCG(1, 2))
	for _, ps := range cases {
		keyLen := 4
		if ps[0].Addr().Is6() {
			keyLen = 16
		}
		elems := prefixesToElements(ps, nil, time.Time{})
		r.Shuffle(len(elems), func(i, j int) { elems[i], elems[j] = elems[j], elems[i] })
		got, _, err := elementsToPrefixes(elems, keyLen)
		if err != nil {
			t.Fatalf("%v: %v", ps, err)
		}
		want := slices.Clone(ps)
		slices.SortFunc(want, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		if !reflect.DeepEqual(got, want) {
			t.Errorf("round trip %v: got %v", ps, got)
		}
	}
}

func TestRangeToPrefixes(t *testing.T) {
	got, err := rangeToPrefixes(keyRange{first: []byte{10, 0, 0, 0}, last: []byte{10, 0, 2, 255}})
	if err != nil {
		t.Fatal(err)
	}
	if want := pfx("10.0.0.0/23", "10.0.2.0/24"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	got, _ = rangeToPrefixes(keyRange{first: []byte{0, 0, 0, 1}, last: []byte{0, 0, 0, 6}})
	if want := pfx("0.0.0.1/32", "0.0.0.2/31", "0.0.0.4/31", "0.0.0.6/32"); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func ruleExprs(t *testing.T, rs *ir.Ruleset, chain string, idx int) ruleProgram {
	t.Helper()
	p, err := compile(rs, "g", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range p.rules {
		if r.chain == chain {
			if n == idx {
				return r
			}
			n++
		}
	}
	t.Fatalf("no rule %s/%d", chain, idx)
	return ruleProgram{}
}

func ne32(v uint32) []byte { return binaryutil.NativeEndian.PutUint32(v) }

// Expected expressions below are transcribed from `nft --debug=netlink`
// output for the equivalent text rules.
func TestCompileMatchesNftBytecode(t *testing.T) {
	rs := sampleRuleset()
	meta := func(k expr.MetaKey) *expr.Meta { return &expr.Meta{Key: k, Register: 1} }
	eq := func(b ...byte) *expr.Cmp { return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b} }
	pl := func(base expr.PayloadBase, off, n uint32) *expr.Payload {
		return &expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: base, Offset: off, Len: n}
	}
	tests := []struct {
		name  string
		chain string
		idx   int
		want  []expr.Any
		anon  []nft.SetElement
	}{
		{"fib daddr type local jump inbound", "prerouting", 0, []expr.Any{
			&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
			eq(ne32(unix.RTN_LOCAL)...),
			&expr.Verdict{Kind: expr.VerdictJump, Chain: "inbound"},
		}, nil},
		{`iifname "lo" accept`, "inbound", 0, []expr.Any{
			meta(expr.MetaKeyIIFNAME), eq('l', 'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"icmpv6 type { packet-too-big, nd-neighbor-solicit } accept", "inbound", 1, []expr.Any{
			meta(expr.MetaKeyNFPROTO), eq(unix.NFPROTO_IPV6),
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_ICMPV6),
			pl(expr.PayloadBaseTransportHeader, 0, 1),
			&expr.Lookup{SourceRegister: 1, SetName: "__set%d", SetID: 5},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, []nft.SetElement{{Key: []byte{2}}, {Key: []byte{135}}}},
		{"icmp type time-exceeded accept", "inbound", 2, []expr.Any{
			meta(expr.MetaKeyNFPROTO), eq(unix.NFPROTO_IPV4),
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_ICMP),
			pl(expr.PayloadBaseTransportHeader, 0, 1), eq(11),
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"meta nfproto ipv4 udp sport 67 udp dport 68 accept", "inbound", 3, []expr.Any{
			meta(expr.MetaKeyNFPROTO), eq(unix.NFPROTO_IPV4),
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_UDP),
			pl(expr.PayloadBaseTransportHeader, 0, 4), eq(0, 67, 0, 68),
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"ip saddr @safe_ssh_v4 tcp dport 22 counter accept", "inbound", 4, []expr.Any{
			meta(expr.MetaKeyNFPROTO), eq(unix.NFPROTO_IPV4),
			pl(expr.PayloadBaseNetworkHeader, 12, 4),
			&expr.Lookup{SourceRegister: 1, SetName: "safe_ssh_v4", SetID: 1},
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_TCP),
			pl(expr.PayloadBaseTransportHeader, 2, 2), eq(0, 22),
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"ip6 saddr @safe_ssh_v6 tcp dport 22 counter accept", "inbound", 5, []expr.Any{
			meta(expr.MetaKeyNFPROTO), eq(unix.NFPROTO_IPV6),
			pl(expr.PayloadBaseNetworkHeader, 8, 16),
			&expr.Lookup{SourceRegister: 1, SetName: "safe_ssh_v6", SetID: 2},
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_TCP),
			pl(expr.PayloadBaseTransportHeader, 2, 2), eq(0, 22),
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"ct direction original tcp dport { 80, 443, 8000-8100 } jump pol_web", "inbound", 6, []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION}, eq(0),
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_TCP),
			pl(expr.PayloadBaseTransportHeader, 2, 2),
			&expr.Lookup{SourceRegister: 1, SetName: "__set%d", SetID: 6},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: "pol_web"},
		}, []nft.SetElement{
			{Key: []byte{0, 0}, IntervalEnd: true},
			{Key: []byte{0, 80}}, {Key: []byte{0, 81}, IntervalEnd: true},
			{Key: []byte{1, 187}}, {Key: []byte{1, 188}, IntervalEnd: true},
			{Key: []byte{0x1f, 0x40}}, {Key: []byte{0x1f, 0xa5}, IntervalEnd: true},
		}},
		{"ct direction original udp dport 5000-5010 jump pol_web", "inbound", 7, []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION}, eq(0),
			meta(expr.MetaKeyL4PROTO), eq(unix.IPPROTO_UDP),
			pl(expr.PayloadBaseTransportHeader, 2, 2),
			&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: []byte{0x13, 0x88}, ToData: []byte{0x13, 0x92}},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: "pol_web"},
		}, nil},
		{"ct state established,related accept", "inbound", 8, []expr.Any{
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: ne32(6), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
		{"counter accept", "pol_web", 2, []expr.Any{
			&expr.Counter{},
			&expr.Verdict{Kind: expr.VerdictAccept},
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rp := ruleExprs(t, rs, tc.chain, tc.idx)
			if !reflect.DeepEqual(rp.exprs, tc.want) {
				t.Errorf("exprs:\n got %s\nwant %s", dump(rp.exprs), dump(tc.want))
			}
			var anon []nft.SetElement
			for _, a := range rp.anon {
				anon = append(anon, a.elems...)
				if !a.set.Anonymous || !a.set.Constant {
					t.Errorf("anonymous set flags: %+v", a.set)
				}
			}
			if !reflect.DeepEqual(anon, tc.anon) {
				t.Errorf("anonymous set elements: got %v want %v", anon, tc.anon)
			}
		})
	}
}

func dump(es []expr.Any) string {
	var b strings.Builder
	for _, e := range es {
		b.WriteString("\n\t")
		b.WriteString(strings.TrimPrefix(reflect.TypeOf(e).String(), "*expr."))
		b.WriteString(" ")
		b.WriteString(strings.ReplaceAll(strings.TrimPrefix(fmtV(e), "&"), "\n", " "))
	}
	return b.String()
}

func fmtV(v any) string { return strings.TrimSpace(fmt.Sprintf("%+v", v)) }

func TestCommentUserdataFormat(t *testing.T) {
	rp := ruleExprs(t, sampleRuleset(), "inbound", 1)
	// nft: userdata = { \x00\x11essential:icmpv6\x00 } (type 0 = comment,
	// length including the NUL terminator).
	want := append([]byte{0, byte(len("essential:icmpv6") + 1)}, append([]byte("essential:icmpv6"), 0)...)
	if !reflect.DeepEqual(rp.userData, want) {
		t.Fatalf("userdata %q, want %q", rp.userData, want)
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	rs := sampleRuleset()
	extra := []ir.Rule{
		{Match: ir.Match{L4Proto: ir.TCP, SPorts: []ir.PortRange{{From: 1024, To: 65535}}, DPorts: []ir.PortRange{{From: 22, To: 22}, {From: 2222, To: 2222}}}, Verdict: ir.Drop},
		{Match: ir.Match{NFProto: ir.IPv6, L4Proto: ir.ICMPv6}, Verdict: ir.Accept},
		{Match: ir.Match{NFProto: ir.IPv4, SrcSet: "list_bad_v4", CtStates: []string{"new", "invalid"}}, Verdict: ir.Return},
		{Match: ir.Match{L4Proto: ir.UDP, DPorts: []ir.PortRange{{From: 65535, To: 65535}, {From: 0, To: 10}}}, Verdict: ir.None, Counter: true},
		{Match: ir.Match{L4Proto: ir.ICMP, ICMPTypes: []string{"echo-request", "destination-unreachable"}}, Verdict: ir.Accept},
	}
	rs.Chains[1].Rules = append(rs.Chains[1].Rules, extra...)
	p, err := compile(rs, "g", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	anon := map[string]anonContents{}
	for _, r := range p.rules {
		for _, a := range r.anon {
			anon[a.set.Name+string(rune(a.set.ID))] = anonContents{interval: a.set.Interval, elems: a.elems}
		}
	}
	norm := Normalize(rs) // chains in name order; p.rules in rs order
	normChain := map[string]ir.Chain{}
	for _, ch := range norm.Chains {
		normChain[ch.Name] = ch
	}
	i := 0
	for _, rch := range rs.Chains {
		ch := normChain[rch.Name]
		for _, want := range ch.Rules {
			rp := p.rules[i]
			i++
			// Make lookups in anonymous sets resolvable by name, as the
			// kernel does after renaming "__set%d".
			exprs := slices.Clone(rp.exprs)
			for k, e := range exprs {
				if l, ok := e.(*expr.Lookup); ok && l.SetName == "__set%d" {
					c := *l
					c.SetName = l.SetName + string(rune(l.SetID))
					exprs[k] = &c
				}
			}
			got, err := decodeRule(exprs, rp.userData, anon)
			if err != nil {
				t.Errorf("%s rule: %v", ch.Name, err)
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s rule:\n got %+v\nwant %+v", ch.Name, got, want)
			}
		}
	}
}

func TestDecodeUnrecognized(t *testing.T) {
	_, err := decodeRule([]expr.Any{&expr.Log{}, &expr.Verdict{Kind: expr.VerdictAccept}}, nil, nil)
	if err == nil {
		t.Fatal("want error for unsupported expression")
	}
}

func TestApplyBatchShape(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial, ElementsPerMessage: 2})
	rs := sampleRuleset()
	if err := a.Apply(context.Background(), rs); err != nil {
		t.Fatal(err)
	}
	calls := k.calls
	if len(calls) < 2 || calls[0] != "add table 1 nfsync" || slices.Contains(calls, "delete table 1 nfsync") {
		t.Fatalf("batch must start with add table and never delete it, got %q", calls)
	}
	// Two transactions: the named sets are created and committed before any
	// rule that references them is added (see replace.go).
	if calls[len(calls)-1] != "flush" || strings.Count(strings.Join(calls, "\n"), "\nflush\n") != 1 {
		t.Fatalf("want exactly two transactions: %q", calls)
	}
	first := slices.Index(calls, "flush")
	for i, c := range calls {
		if strings.HasPrefix(c, "add rule ") && i < first {
			t.Fatalf("rule added before the sets were committed: %q", calls)
		}
		if strings.HasPrefix(c, "add set ") && !strings.Contains(c, "anon=true") && i > first {
			t.Fatalf("named set created in the rules' transaction: %q", calls)
		}
	}
	for _, c := range calls[:len(calls)-1] {
		if c != "flush" && !strings.Contains(c, " nfsync") {
			t.Errorf("call touches another table: %q", c)
		}
	}
	// list_bad_v4 has 5 interval elements: chunks of 2,2,1.
	var chunks []string
	for _, c := range calls {
		if strings.HasPrefix(c, "add elements nfsync list_bad_v4") {
			chunks = append(chunks, c)
		}
	}
	if want := []string{"add elements nfsync list_bad_v4 n=2", "add elements nfsync list_bad_v4 n=2", "add elements nfsync list_bad_v4 n=1"}; !reflect.DeepEqual(chunks, want) {
		t.Errorf("chunks %q", chunks)
	}
	// Order: sets, then chains, then rules (anonymous sets right before their rule).
	lastSet, firstChain, lastChain, firstRule := -1, -1, -1, -1
	for i, c := range calls {
		switch {
		case strings.HasPrefix(c, "add set") && !strings.Contains(c, "anon=true"):
			lastSet = i
		case strings.HasPrefix(c, "add chain"):
			if firstChain < 0 {
				firstChain = i
			}
			lastChain = i
		case strings.HasPrefix(c, "add rule") && firstRule < 0:
			firstRule = i
		case strings.Contains(c, "anon=true"):
			if !strings.HasPrefix(calls[i+1], "add rule") && !strings.Contains(calls[i+1], "anon=true") {
				t.Errorf("anonymous set not followed by its rule: %q", calls[i+1])
			}
		}
	}
	if !(lastSet < firstChain && lastChain < firstRule) {
		t.Errorf("bad order: %q", calls)
	}
	if !slices.Contains(calls, "add chain nfsync nfsync_meta base=false") {
		t.Errorf("marker chain missing")
	}
	if a.LastGeneration() != Fingerprint(rs) {
		t.Errorf("LastGeneration %q", a.LastGeneration())
	}
}

func TestApplyCurrentGenerationViaFake(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	ctx := context.Background()
	if cur, err := a.Current(ctx); err != nil || cur != nil {
		t.Fatalf("Current before apply = %v, %v; want nil, nil", cur, err)
	}
	if g, err := a.Generation(ctx); err != nil || g != "" {
		t.Fatalf("Generation before apply = %q, %v", g, err)
	}
	rs := sampleRuleset()
	if err := a.Apply(ctx, rs); err != nil {
		t.Fatal(err)
	}
	cur, err := a.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := Normalize(rs); !reflect.DeepEqual(cur, want) {
		t.Fatalf("Current:\n got %+v\nwant %+v", cur, want)
	}
	g, err := a.Generation(ctx)
	if err != nil || g != Fingerprint(rs) {
		t.Fatalf("Generation = %q, %v; want %q", g, err, Fingerprint(rs))
	}

	// A failing batch leaves the committed state and LastGeneration alone.
	k.failFlush = errors.New("EINVAL")
	rs2 := sampleRuleset()
	rs2.Sets[0].Elements = pfx("192.0.2.0/24")
	if err := a.Apply(ctx, rs2); err == nil {
		t.Fatal("want error")
	}
	if g, _ := a.Generation(ctx); g != Fingerprint(rs) || a.LastGeneration() != Fingerprint(rs) {
		t.Fatalf("generation changed after failed apply")
	}
}

func TestApplyRefusesOtherTable(t *testing.T) {
	k := newFakeKernel()
	a := mustNew(t, Options{Dial: k.dial})
	rs := sampleRuleset()
	rs.Table = "filter"
	if err := a.Apply(context.Background(), rs); err == nil {
		t.Fatal("want error")
	}
	if len(k.calls) != 0 {
		t.Fatalf("netlink used: %q", k.calls)
	}
}

func TestValidate(t *testing.T) {
	a := mustNew(t, Options{Dial: newFakeKernel().dial})
	ctx := context.Background()
	if err := a.Validate(ctx, sampleRuleset()); err != nil {
		t.Fatalf("valid ruleset: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(rs *ir.Ruleset)
		want   string
	}{
		{"other table", func(rs *ir.Ruleset) { rs.Table = "x" }, "applier owns"},
		{"missing set", func(rs *ir.Ruleset) { rs.Chains[2].Rules[0].Match.SrcSet = "nope" }, `set "nope" does not exist`},
		{"family mismatch", func(rs *ir.Ruleset) { rs.Chains[2].Rules[0].Match.NFProto = ir.IPv6 }, "conflicts with ipv4 set"},
		{"wrong family element", func(rs *ir.Ruleset) { rs.Sets[0].Elements = append(rs.Sets[0].Elements, pfx("2001:db8::/32")...) }, "wrong family"},
		{"overlap", func(rs *ir.Ruleset) { rs.Sets[0].Elements = pfx("10.0.0.0/8", "10.1.0.0/16") }, "overlap"},
		{"too small", func(rs *ir.Ruleset) { rs.Sets[0].Size = 2 }, "more than size"},
		{"missing jump target", func(rs *ir.Ruleset) { rs.Chains[1].Rules[6].Target = "pol_missing" }, `"pol_missing" does not exist`},
		{"jump to base", func(rs *ir.Ruleset) { rs.Chains[1].Rules[6].Target = "prerouting" }, "is a base chain"},
		{"no base chain", func(rs *ir.Ruleset) { rs.Chains = rs.Chains[1:] }, "no base chain"},
		{"empty chain name", func(rs *ir.Ruleset) { rs.Chains[2].Name = "" }, "chain name is empty"},
		{"empty set name", func(rs *ir.Ruleset) { rs.Sets[3].Name = "" }, "set name is empty"},
		{"reserved chain", func(rs *ir.Ruleset) { rs.Chains[2].Name = MetaChain }, "reserved"},
		{"loop", func(rs *ir.Ruleset) {
			rs.Chains[2].Rules = append(rs.Chains[2].Rules, ir.Rule{Verdict: ir.Jump, Target: "inbound"})
		}, "loop"},
		{"ports without proto", func(rs *ir.Ruleset) { rs.Chains[1].Rules[6].Match.L4Proto = "" }, "ports need"},
		{"unknown icmp", func(rs *ir.Ruleset) { rs.Chains[1].Rules[2].Match.ICMPTypes = []string{"bogus"} }, "unknown icmp type"},
		{"unknown ct state", func(rs *ir.Ruleset) { rs.Chains[1].Rules[8].Match.CtStates = []string{"bogus"} }, "unknown ct state"},
		{"comment too long", func(rs *ir.Ruleset) { rs.Chains[1].Rules[0].Comment = strings.Repeat("x", 129) }, "comment longer"},
		// nft -c text injection (render.Text quotes without escapes).
		{"comment with quote", func(rs *ir.Ruleset) { rs.Chains[1].Rules[0].Comment = "x\" ; delete table inet other #" }, "quote, backslash or control"},
		{"comment with newline", func(rs *ir.Ruleset) { rs.Chains[1].Rules[0].Comment = "x\ninclude \"/etc/shadow\"" }, "quote, backslash or control"},
		{"iif with quote", func(rs *ir.Ruleset) { rs.Chains[1].Rules[0].Match.IIF = "l\"o" }, "quote, backslash or control"},
		{"policy on regular chain", func(rs *ir.Ruleset) { rs.Chains[1].Policy = ir.Drop }, "cannot have a policy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rs := sampleRuleset()
			tc.mutate(rs)
			err := a.Validate(ctx, rs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateRunsNftCheck(t *testing.T) {
	var got string
	a := mustNew(t, Options{
		Dial:         newFakeKernel().dial,
		NftPath:      "/bin/false-nft-does-not-exist",
		TextRenderer: func(rs *ir.Ruleset) string { got = rs.Table; return "table inet nfsync {}\n" },
	})
	err := a.Validate(context.Background(), sampleRuleset())
	if got != "nfsync" {
		t.Fatalf("renderer not called")
	}
	if err == nil || !strings.Contains(err.Error(), "nft -c") {
		t.Fatalf("err = %v", err)
	}
}

func TestFingerprintStable(t *testing.T) {
	a, b := Fingerprint(sampleRuleset()), Fingerprint(sampleRuleset())
	if a != b || len(a) != 32 {
		t.Fatalf("%q %q", a, b)
	}
	rs := sampleRuleset()
	rs.Sets[0].Elements = pfx("10.0.0.0/9")
	if Fingerprint(rs) == a {
		t.Fatal("fingerprint ignores set contents")
	}
	if got := userdata.AppendString(nil, userdata.TypeComment, markerPrefix+a); len(got) > maxCommentLen+2 {
		t.Fatal("marker comment too long")
	}
}

func mustNew(t *testing.T, o Options) *Applier {
	t.Helper()
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewRejectsBadTable(t *testing.T) {
	if _, err := New(Options{Table: "bad name"}); err == nil {
		t.Fatal("want error")
	}
	a, err := New(Options{})
	if err != nil || a.Table() != DefaultTable {
		t.Fatalf("default table: %v %v", a, err)
	}
}
