package render

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

func pr(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, x := range s {
		out[i] = netip.MustParsePrefix(x)
	}
	return out
}

func ports(s ...string) []config.PortRange {
	out := make([]config.PortRange, len(s))
	for i, x := range s {
		r, err := config.ParsePortRange(x)
		if err != nil {
			panic(err)
		}
		out[i] = r
	}
	return out
}

var sshSafe = []config.SafeEntry{{
	Name: "ssh-mgmt", Proto: "tcp", Ports: ports("22"),
	Sources: []string{"10.0.0.0/8", "192.0.2.10", "2001:db8:1::/48"},
}}

var testLists = map[string]lists.List{
	"office":          {V4: pr("198.51.100.0/24", "203.0.113.7/32")},
	"partners-v6":     {V6: pr("2001:db8:100::/40", "2001:db8:ffff::1/128")},
	"blocklist-abuse": {V4: pr("203.0.113.0/24", "198.18.0.0/15", "192.0.2.1/32", "192.0.2.3/32", "192.0.2.5/32", "192.0.2.7/32", "192.0.2.9/32", "192.0.2.11/32", "192.0.2.13/32", "192.0.2.15/32", "0.0.0.0/8"), V6: pr("2001:db8:bad::/48")},
	"mixed":           {V4: pr("100.64.0.0/10", "192.0.2.0/25", "192.0.2.128/25"), V6: pr("fd00::/8")},
	"unused":          {V4: pr("1.1.1.1/32")},
	"temp-blocks": {
		V4: pr("192.0.2.0/24", "198.51.100.0/24", "203.0.113.7/32"),
		V6: pr("2001:db8:bad::/48"),
		Expires: map[netip.Prefix]time.Time{
			netip.MustParsePrefix("192.0.2.0/24"):      goldenNow.Add(-time.Hour), // already expired: not printed
			netip.MustParsePrefix("203.0.113.7/32"):    time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC),
			netip.MustParsePrefix("2001:db8:bad::/48"): time.Date(2026, 12, 10, 1, 2, 3, 500e6, time.UTC),
		},
	},
}

// goldenNow is the time golden output's element timeouts are relative to.
var goldenNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func pol(name, mode string, tcp, udp []config.PortRange, allow, deny []string) config.Policy {
	return config.Policy{Name: name, Mode: mode, Ports: config.Ports{TCP: tcp, UDP: udp}, Allow: allow, Deny: deny}
}

type goldenCase struct {
	name string
	in   Input
	base bool
}

func goldenCases() []goldenCase {
	return []goldenCase{
		{name: "baseline", base: true, in: Input{Table: "nfsync", SafeList: sshSafe}},
		{name: "allow_listed", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("admin", config.PolicyAllowListed, ports("8443"), nil, []string{"office"}, nil)}},
		}},
		{name: "deny_listed", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("public-web", config.PolicyDenyListed, ports("80", "443"), nil, nil, []string{"blocklist-abuse"})}},
		}},
		{name: "combined_allow_deny", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("api", config.PolicyAllowListed, ports("443"), nil,
				[]string{"office", "partners-v6"}, []string{"blocklist-abuse"})}},
		}},
		{name: "mixed_v4_v6", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("internal", config.PolicyAllowListed, ports("9000-9100"), nil, []string{"mixed"}, nil)}},
		}},
		{name: "safe_list_multi", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, Lists: testLists,
			SafeList: []config.SafeEntry{
				{Name: "ssh-mgmt", Proto: "tcp", Ports: ports("22"), Sources: []string{"10.0.0.0/8", "10.1.0.0/16", "192.0.2.10"}},
				{Name: "monitoring", Sources: []string{"192.0.2.50", "2001:db8::50"}},
				{Name: "v6-bastion", Proto: "tcp", Ports: ports("22", "2222"), Sources: []string{"2001:db8:2::/64"}},
				{Name: "dns", Ports: ports("53"), Sources: []string{"192.0.2.53"}},
			},
		}},
		{name: "default_accept", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundAccept, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("public-web", config.PolicyDenyListed, ports("80", "443"), nil, nil, []string{"blocklist-abuse"})}},
		}},
		{name: "failed_states", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{
				{Policy: pol("closed", config.PolicyAllowListed, ports("5432"), nil, []string{"unused"}, nil), State: FailedClosed},
				{Policy: pol("open", config.PolicyDenyListed, ports("8080"), nil, nil, []string{"unused"}), State: FailedOpen},
				{Policy: pol("closed-new", config.PolicyAllowListed, ports("8300"), nil, []string{"unused"}, nil), State: FailedClosedNew},
				{Policy: pol("web", config.PolicyDenyListed, ports("443"), nil, nil, []string{"blocklist-abuse"})},
			},
		}},
		{name: "expiring_entries", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{{Policy: pol("public-web", config.PolicyDenyListed, ports("80", "443"), nil, nil, []string{"temp-blocks"})}},
		}},
		{name: "udp_ranges", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			Policies: []PolicyInput{
				{Policy: pol("game", config.PolicyAllowListed, ports("27015"), ports("27000-27031", "27030-27040", "4380", "3478"), []string{"office"}, nil)},
				{Policy: pol("dns", config.PolicyDenyListed, ports("53"), ports("53"), nil, []string{"blocklist-abuse"})},
			},
		}},
		{name: "drop_log", in: Input{
			Table: "nfsync", DefaultInbound: config.InboundDrop, SafeList: sshSafe, Lists: testLists,
			DropLog: &DropLog{Group: 2710, Rate: 5, Burst: 10, DefaultInbound: true},
			Policies: []PolicyInput{
				{Policy: pol("web", config.PolicyDenyListed, ports("443"), nil, nil, []string{"blocklist-abuse"})},
				{Policy: pol("admin", config.PolicyAllowListed, ports("8443"), nil, []string{"office"}, nil)},
				{Policy: pol("stale", config.PolicyAllowListed, ports("5432"), nil, []string{"unused"}, nil), State: FailedClosed},
			},
		}},
	}
}

func TestGolden(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			var rs *ir.Ruleset
			var err error
			if tc.base {
				rs, err = Baseline(tc.in.Table, tc.in.SafeList)
			} else {
				rs, err = Render(tc.in)
			}
			if err != nil {
				t.Fatal(err)
			}
			checkPrecedence(t, rs)
			got := TextAt(rs, goldenNow)
			if again := TextAt(mustRender(t, tc), goldenNow); again != got {
				t.Fatal("rendering is not deterministic")
			}
			path := filepath.Join("testdata", tc.name+".nft")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test -update)", err)
			}
			if string(want) != got {
				t.Errorf("%s mismatch (run go test -update to accept)\n--- got ---\n%s", path, got)
			}
		})
	}
}

func mustRender(t *testing.T, tc goldenCase) *ir.Ruleset {
	t.Helper()
	if tc.base {
		rs, err := Baseline(tc.in.Table, tc.in.SafeList)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	rs, err := Render(tc.in)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func chain(rs *ir.Ruleset, name string) *ir.Chain {
	for i := range rs.Chains {
		if rs.Chains[i].Name == name {
			return &rs.Chains[i]
		}
	}
	return nil
}

// checkPrecedence asserts the ordering invariants of spec section 5 on any
// rendered ruleset.
func checkPrecedence(t *testing.T, rs *ir.Ruleset) {
	t.Helper()
	pre := chain(rs, ChainPrerouting)
	if pre == nil || pre.Hook != "prerouting" || pre.Priority != -150 || pre.Policy != ir.Accept ||
		len(pre.Rules) != 1 || pre.Rules[0].Target != ChainInbound || !pre.Rules[0].Match.FibDaddrLocal {
		t.Fatalf("bad prerouting chain: %+v", pre)
	}
	in := chain(rs, ChainInbound)
	if in == nil || in.Hook != "" {
		t.Fatal("missing regular inbound chain")
	}
	lastSafe, firstJump, lastJump, established := -1, -1, -1, -1
	for i, r := range in.Rules {
		switch {
		case strings.HasPrefix(r.Match.SrcSet, "safe_"):
			lastSafe = i
		case r.Verdict == ir.Jump:
			if firstJump < 0 {
				firstJump = i
			}
			lastJump = i
			if !r.Match.CtDirectionOriginal {
				t.Errorf("policy jump %d lacks ct direction original", i)
			}
		case len(r.Match.CtStates) > 0:
			established = i
		}
		if r.Verdict == ir.Jump && strings.HasPrefix(r.Match.SrcSet, "safe_") {
			t.Errorf("safe rule %d jumps", i)
		}
	}
	if firstJump >= 0 && lastSafe > firstJump {
		t.Errorf("safe-list rule %d after policy jump %d", lastSafe, firstJump)
	}
	if established < 0 || established < lastJump {
		t.Errorf("established accept (%d) must follow all policy jumps (last %d)", established, lastJump)
	}
	last := in.Rules[len(in.Rules)-1]
	for i, r := range in.Rules {
		if r.Verdict == ir.Drop && i != len(in.Rules)-1 {
			t.Errorf("drop rule %d is not last in inbound", i)
		}
	}
	if last.Verdict == ir.Drop && established != len(in.Rules)-2 &&
		!(established == len(in.Rules)-3 && in.Rules[len(in.Rules)-2].Log != nil) {
		t.Errorf("final drop must directly follow established accept")
	}
	// Policy chains: all deny before all allow, default verdict last.
	for _, c := range rs.Chains {
		if !strings.HasPrefix(c.Name, "pol_") {
			continue
		}
		seenAllow := false
		for i, r := range c.Rules {
			isList := strings.HasPrefix(r.Match.SrcSet, "list_")
			if r.Log != nil {
				// drop-log twin: same match as the next rule, which drops
				if i+1 >= len(c.Rules) || c.Rules[i+1].Verdict != ir.Drop ||
					!reflect.DeepEqual(c.Rules[i+1].Match, r.Match) || r.Verdict != ir.None {
					t.Errorf("%s: log rule %d is not a verdict-less twin of the drop rule after it", c.Name, i)
				}
				continue
			}
			switch {
			case isList && r.Verdict == ir.Accept:
				seenAllow = true
			case isList && r.Verdict == ir.Drop && seenAllow:
				t.Errorf("%s: deny rule %d after an allow rule", c.Name, i)
			case !isList && len(r.Match.CtStates) > 0 && r.Verdict == ir.Accept:
				// failed closed (new only): established flows first
			case !isList && i != len(c.Rules)-1:
				t.Errorf("%s: unconditional rule %d is not last", c.Name, i)
			}
		}
		if len(c.Rules) == 0 || c.Rules[len(c.Rules)-1].Match.SrcSet != "" {
			t.Errorf("%s: missing default verdict", c.Name)
		}
	}
	// Every referenced set exists.
	sets := map[string]bool{}
	for _, s := range rs.Sets {
		sets[s.Name] = true
	}
	for _, c := range rs.Chains {
		for _, r := range c.Rules {
			if r.Match.SrcSet != "" && !sets[r.Match.SrcSet] {
				t.Errorf("%s references missing set %s", c.Name, r.Match.SrcSet)
			}
			if r.Verdict == ir.Jump && chain(rs, r.Target) == nil {
				t.Errorf("%s jumps to missing chain %s", c.Name, r.Target)
			}
		}
	}
}

func TestDefaultInbound(t *testing.T) {
	for _, tc := range []struct {
		v    string
		drop bool
	}{{"drop", true}, {"", true}, {"accept", false}} {
		rs, err := Render(Input{Table: "nfsync", DefaultInbound: tc.v})
		if err != nil {
			t.Fatal(err)
		}
		in := chain(rs, ChainInbound)
		got := in.Rules[len(in.Rules)-1].Verdict == ir.Drop
		if got != tc.drop {
			t.Errorf("default_inbound %q: final drop = %v", tc.v, got)
		}
	}
}

func TestUnusedAndFailedListsNotRendered(t *testing.T) {
	rs, err := Render(goldenCases()[7].in) // failed_states
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rs.Sets {
		if strings.Contains(s.Name, "unused") || strings.Contains(s.Name, "office") {
			t.Errorf("unexpected set %s", s.Name)
		}
	}
	if c := chain(rs, "pol_closed"); len(c.Rules) != 1 || c.Rules[0].Verdict != ir.Drop {
		t.Errorf("pol_closed = %+v", c.Rules)
	}
	if c := chain(rs, "pol_open"); len(c.Rules) != 1 || c.Rules[0].Verdict != ir.Accept {
		t.Errorf("pol_open = %+v", c.Rules)
	}
}

func TestEmptyListSetsRendered(t *testing.T) {
	rs, err := Render(Input{
		Table: "nfsync", Lists: map[string]lists.List{"empty": {}},
		Policies: []PolicyInput{{Policy: pol("p", config.PolicyDenyListed, ports("80"), nil, nil, []string{"empty"})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.Sets) != 2 || rs.Sets[0].Name != "list_empty_v4" || rs.Sets[1].Name != "list_empty_v6" {
		t.Fatalf("sets = %+v", rs.Sets)
	}
	if !strings.Contains(Text(rs), "set list_empty_v4 {\n\t\ttype ipv4_addr\n\t\tsize 1024\n\t\tflags interval\n\t}") {
		t.Errorf("empty set text wrong:\n%s", Text(rs))
	}
}

func TestErrors(t *testing.T) {
	good := pol("p", config.PolicyAllowListed, ports("80"), nil, []string{"office"}, nil)
	for name, in := range map[string]Input{
		"bad table":           {Table: "nf-sync"},
		"empty table":         {},
		"bad default":         {Table: "t", DefaultInbound: "reject"},
		"unknown list":        {Table: "t", Policies: []PolicyInput{{Policy: good}}},
		"bad mode":            {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: pol("p", "whatever", ports("80"), nil, []string{"office"}, nil)}}},
		"no ports":            {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: pol("p", config.PolicyAllowListed, nil, nil, []string{"office"}, nil)}}},
		"policy collision":    {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: good}, {Policy: pol("p", config.PolicyAllowListed, ports("81"), nil, []string{"office"}, nil)}}},
		"policy dash/under":   {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: pol("a-b", config.PolicyAllowListed, ports("80"), nil, []string{"office"}, nil)}, {Policy: pol("a_b", config.PolicyAllowListed, ports("81"), nil, []string{"office"}, nil)}}},
		"list collision":      {Table: "t", Lists: map[string]lists.List{"x-y": {}, "x_y": {}}},
		"bad policy name":     {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: pol("Bad Name", config.PolicyAllowListed, ports("80"), nil, []string{"office"}, nil)}}},
		"bad state":           {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: good, State: 42}}},
		"bad port":            {Table: "t", Lists: testLists, Policies: []PolicyInput{{Policy: pol("p", config.PolicyAllowListed, []config.PortRange{{From: 0, To: 0}}, nil, []string{"office"}, nil)}}},
		"safe no sources":     {Table: "t", SafeList: []config.SafeEntry{{Name: "x"}}},
		"safe bad source":     {Table: "t", SafeList: []config.SafeEntry{{Name: "x", Sources: []string{"not-an-ip"}}}},
		"safe bad proto":      {Table: "t", SafeList: []config.SafeEntry{{Name: "x", Proto: "sctp", Sources: []string{"10.0.0.1"}}}},
		"safe duplicate":      {Table: "t", SafeList: []config.SafeEntry{{Name: "x", Sources: []string{"10.0.0.1"}}, {Name: "x", Sources: []string{"10.0.0.2"}}}},
		"list wrong family":   {Table: "t", Lists: map[string]lists.List{"office": {V4: pr("2001:db8::/32")}}, Policies: []PolicyInput{{Policy: good}}},
		"list invalid prefix": {Table: "t", Lists: map[string]lists.List{"office": {V4: []netip.Prefix{{}}}}, Policies: []PolicyInput{{Policy: good}}},
	} {
		if _, err := Render(in); err == nil {
			t.Errorf("%s: expected error", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
}

func TestExpiringEntries(t *testing.T) {
	var tc goldenCase
	for _, c := range goldenCases() {
		if c.name == "expiring_entries" {
			tc = c
		}
	}
	rs := mustRender(t, tc)
	var set *ir.Set
	for i := range rs.Sets {
		if rs.Sets[i].Name == "list_temp_blocks_v4" {
			set = &rs.Sets[i]
		}
	}
	// The renderer passes expiries through (the agent filters expired
	// entries before rendering); TextAt leaves expired ones out.
	if set == nil || len(set.Elements) != 3 || len(set.Expires) != 2 {
		t.Fatalf("set %+v", set)
	}
	if strings.Contains(TextAt(rs, goldenNow), "192.0.2.0/24") {
		t.Fatal("expired element printed")
	}
	// Once every expiring element of a set has expired, it loses the
	// timeout flag.
	later := TextAt(rs, time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	if strings.Contains(later, "203.0.113.7") || !strings.Contains(later, "flags interval\n\t\telements = { 198.51.100.0/24 }") {
		t.Fatalf("later:\n%s", later)
	}

	for d, want := range map[time.Duration]string{
		0: "1s", time.Millisecond: "1s", time.Second: "1s", 1500 * time.Millisecond: "2s",
		time.Hour: "1h", 26*time.Hour + 3*time.Minute + 4*time.Second: "1d2h3m4s", 48 * time.Hour: "2d",
	} {
		if got := nftDuration(d); got != want {
			t.Errorf("nftDuration(%v) = %q, want %q", d, got, want)
		}
	}

	// A contained entry outliving its container is rejected.
	in := tc.in
	in.Lists = map[string]lists.List{"temp-blocks": {
		V4:      pr("10.0.0.0/8", "10.1.0.0/16"),
		Expires: map[netip.Prefix]time.Time{netip.MustParsePrefix("10.0.0.0/8"): goldenNow},
	}}
	if _, err := Render(in); err == nil || !strings.Contains(err.Error(), "expires later or never") {
		t.Fatalf("err = %v", err)
	}
}

func TestNormalize(t *testing.T) {
	got, err := normalize(pr("10.1.0.0/16", "10.0.0.0/8", "10.0.0.5/32", "192.0.2.1/24", "192.0.3.0/24"), ir.IPv4, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := pr("10.0.0.0/8", "192.0.2.0/24", "192.0.3.0/24")
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestPortRanges(t *testing.T) {
	got, _ := portRanges(ports("443", "80", "8000-8100", "8050-8200", "8201", "79"))
	want := []ir.PortRange{{From: 79, To: 80}, {From: 443, To: 443}, {From: 8000, To: 8201}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	got, _ = portRanges(ports("1-65535", "65535"))
	if len(got) != 1 || got[0] != (ir.PortRange{From: 1, To: 65535}) {
		t.Fatalf("got %v", got)
	}
}

func TestSetSize(t *testing.T) {
	for n, want := range map[int]uint32{0: 1024, 1: 1024, 256: 1024, 257: 2048, 50000: 262144} {
		if got := SetSize(n); got != want {
			t.Errorf("SetSize(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestCommentTruncation(t *testing.T) {
	long := strings.Repeat("é", 100) // 200 bytes
	c := comment(long)
	if len(c) > maxCommentLen || !strings.HasPrefix(long, c) || len(c)%2 != 0 {
		t.Errorf("bad truncation: %d bytes", len(c))
	}
}
