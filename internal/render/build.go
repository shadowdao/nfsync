package render

import (
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
)

// Fixed chain names and the base chain priority (decision D3).
const (
	ChainPrerouting = "prerouting"
	ChainInbound    = "inbound"
	// PreroutingPriority sits after conntrack (-200) and before DNAT (-100).
	PreroutingPriority = -150
)

// Set sizing (decision D6: sets get an explicit size).
//
// The size is a capacity limit, not a preallocation, so it is generous:
//
//	size = max(MinSetSize, nextPowerOfTwo(4 * elements))
//
// Factor 2 because the kernel's interval (rbtree) backend stores an interval
// as a start and an end element, and factor 2 again as headroom so that a
// list can roughly double before the set must be recreated. Rounding up to a
// power of two keeps the size stable while a list fluctuates a little, which
// lets an emitter update elements in place (flush + add) for most updates.
const (
	MinSetSize = 1024
	MaxSetSize = 1 << 31
)

// SetSize returns the explicit size for a set holding n prefixes.
func SetSize(n int) uint32 {
	want := uint64(n) * 4
	if want <= MinSetSize {
		return MinSetSize
	}
	p := uint64(1) << bits.Len64(want-1)
	if p > MaxSetSize {
		p = MaxSetSize
	}
	return uint32(p)
}

// essentialICMPv6 are always accepted (decision D4). Router solicitations are
// deliberately absent: only routers need to receive them, and nfsync targets
// hosts. Echo requests are not accepted either; allow ping via the safe list
// or a policy if wanted.
var essentialICMPv6 = []string{
	"destination-unreachable",
	"packet-too-big",
	"time-exceeded",
	"parameter-problem",
	"nd-router-advert",
	"nd-neighbor-solicit",
	"nd-neighbor-advert",
}

// essentialICMPv4 are always accepted (decision D4, PMTU discovery and error
// reporting). Echo requests are not; see essentialICMPv6.
var essentialICMPv4 = []string{
	"destination-unreachable",
	"time-exceeded",
	"parameter-problem",
}

// maxCommentLen is the kernel's limit for rule userdata comments.
const maxCommentLen = 128

var (
	// nameRe is what config validation allows for policy, list and safe-list
	// entry names. The renderer re-checks it because names become nft
	// identifiers.
	nameRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	// tableRe: nft identifier, conservative.
	tableRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
)

// ident maps a validated config name to the identifier fragment used in nft
// object names: '-' becomes '_'. Callers must check for collisions.
func ident(name string) string { return strings.ReplaceAll(name, "-", "_") }

// SafeSetName, ListSetName and PolicyChainName give the nft object names the
// renderer uses for a config name (with '-' mapped to '_').
func SafeSetName(entry string, f ir.Family) string {
	return fmt.Sprintf("safe_%s_v%d", ident(entry), f)
}

func ListSetName(list string, f ir.Family) string {
	return fmt.Sprintf("list_%s_v%d", ident(list), f)
}

func PolicyChainName(policy string) string { return "pol_" + ident(policy) }

// identRegistry detects two config names that map to the same identifier.
type identRegistry struct {
	kind string
	seen map[string]string
}

func newRegistry(kind string) *identRegistry {
	return &identRegistry{kind: kind, seen: map[string]string{}}
}

func (r *identRegistry) add(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("render: invalid %s name %q (must match %s)", r.kind, name, nameRe)
	}
	id := ident(name)
	if prev, ok := r.seen[id]; ok {
		if prev == name {
			return fmt.Errorf("render: duplicate %s name %q", r.kind, name)
		}
		return fmt.Errorf("render: %s names %q and %q map to the same identifier %q", r.kind, prev, name, id)
	}
	r.seen[id] = name
	return nil
}

// Baseline renders the boot/never-configured ruleset (spec section 7 step 1):
// essentials, the safe list, established/related accept and a final drop.
func Baseline(table string, safe []config.SafeEntry) (*ir.Ruleset, error) {
	return Render(Input{Table: table, DefaultInbound: config.InboundDrop, SafeList: safe})
}

// Render builds the ruleset for in, following the layout documented in
// package ir and the precedence of spec section 5. An empty DefaultInbound is
// treated as "drop" (the documented default). Render never panics on bad
// input; it returns an error.
func Render(in Input) (*ir.Ruleset, error) {
	if !tableRe.MatchString(in.Table) {
		return nil, fmt.Errorf("render: invalid table name %q (must match %s)", in.Table, tableRe)
	}
	finalDrop := false
	switch in.DefaultInbound {
	case config.InboundDrop, "":
		finalDrop = true
	case config.InboundAccept:
	default:
		return nil, fmt.Errorf("render: invalid default_inbound %q (want %q or %q)",
			in.DefaultInbound, config.InboundDrop, config.InboundAccept)
	}

	rs := &ir.Ruleset{Table: in.Table}
	inbound := ir.Chain{Name: ChainInbound}
	inbound.Rules = append(inbound.Rules, essentialRules()...)

	// 1. Safe list.
	safeNames := newRegistry("safe-list entry")
	for i, e := range in.SafeList {
		if err := safeNames.add(e.Name); err != nil {
			return nil, fmt.Errorf("%w (safe_list[%d])", err, i)
		}
		sets, rules, err := safeEntry(e)
		if err != nil {
			return nil, fmt.Errorf("render: safe_list[%d] (%s): %w", i, e.Name, err)
		}
		rs.Sets = append(rs.Sets, sets...)
		inbound.Rules = append(inbound.Rules, rules...)
	}

	// 2-4. Policies: jump rules in inbound, verdicts in pol_<name>.
	polNames := newRegistry("policy")
	listNames := newRegistry("list")
	for name := range in.Lists {
		if err := listNames.add(name); err != nil {
			return nil, err
		}
	}
	usedLists := map[string]bool{}
	var polChains []ir.Chain
	for i, pi := range in.Policies {
		p := pi.Policy
		if err := polNames.add(p.Name); err != nil {
			return nil, fmt.Errorf("%w (policies[%d])", err, i)
		}
		ch, jumps, used, err := policy(pi, in.Lists)
		if err != nil {
			return nil, fmt.Errorf("render: policies[%d] (%s): %w", i, p.Name, err)
		}
		for _, l := range used {
			usedLists[l] = true
		}
		polChains = append(polChains, ch)
		inbound.Rules = append(inbound.Rules, jumps...)
	}

	for name := range usedLists {
		l := in.Lists[name]
		for _, fam := range []ir.Family{ir.IPv4, ir.IPv6} {
			src := l.V4
			if fam == ir.IPv6 {
				src = l.V6
			}
			elems, err := normalize(src, fam, l.Expires)
			if err != nil {
				return nil, fmt.Errorf("render: list %q: %w", name, err)
			}
			rs.Sets = append(rs.Sets, ir.Set{
				Name:     ListSetName(name, fam),
				Family:   fam,
				Size:     SetSize(len(elems)),
				Elements: elems,
				Expires:  setExpires(elems, l.Expires),
			})
		}
	}

	// 5. Return traffic and related ICMP, after all policy rules.
	inbound.Rules = append(inbound.Rules, ir.Rule{
		Match:   ir.Match{CtStates: []string{"established", "related"}},
		Verdict: ir.Accept,
	})
	// 6. Explicit final drop (D4); the base chain policy stays accept.
	if finalDrop {
		inbound.Rules = append(inbound.Rules, ir.Rule{
			Match:   ir.Match{FibDaddrLocal: true},
			Verdict: ir.Drop,
			Counter: true,
			Comment: DefaultInboundDropComment,
		})
	}

	slices.SortFunc(rs.Sets, func(a, b ir.Set) int { return cmp.Compare(a.Name, b.Name) })
	rs.Chains = append(rs.Chains, ir.Chain{
		Name:     ChainPrerouting,
		Hook:     "prerouting",
		Priority: PreroutingPriority,
		Policy:   ir.Accept,
		Rules: []ir.Rule{{
			Match:   ir.Match{FibDaddrLocal: true},
			Verdict: ir.Jump,
			Target:  ChainInbound,
		}},
	}, inbound)
	rs.Chains = append(rs.Chains, polChains...)
	if in.DropLog != nil {
		addDropLog(rs, in.DropLog)
	}
	return rs, nil
}

// addDropLog inserts a log twin before every drop rule (see DropLog).
func addDropLog(rs *ir.Ruleset, dl *DropLog) {
	for ci := range rs.Chains {
		c := &rs.Chains[ci]
		var out []ir.Rule
		for _, r := range c.Rules {
			if r.Verdict == ir.Drop && (dl.DefaultInbound || r.Comment != DefaultInboundDropComment) {
				prefix := DropLogPrefix + r.Comment
				if len(prefix) > ir.MaxLogPrefix {
					prefix = prefix[:ir.MaxLogPrefix]
				}
				out = append(out, ir.Rule{
					Match: r.Match,
					Log: &ir.Log{Group: dl.Group, Prefix: prefix, Snaplen: DropLogSnaplen,
						Rate: dl.Rate, Burst: dl.Burst},
					Comment: comment("log:" + r.Comment),
				})
			}
			out = append(out, r)
		}
		c.Rules = out
	}
}

// DropLogPrefix starts the NFLOG prefix of every drop-log rule; the rest is
// the drop rule's comment ("policy:web deny abuse", "default_inbound:drop").
const DropLogPrefix = "nfsync "

// DefaultInboundDropComment is the comment of the final default drop.
const DefaultInboundDropComment = "default_inbound:drop"

func essentialRules() []ir.Rule {
	return []ir.Rule{
		{Match: ir.Match{IIF: "lo"}, Verdict: ir.Accept},
		{
			Match:   ir.Match{L4Proto: ir.ICMPv6, ICMPTypes: slices.Clone(essentialICMPv6)},
			Verdict: ir.Accept, Comment: "essential:icmpv6",
		},
		{
			Match:   ir.Match{L4Proto: ir.ICMP, ICMPTypes: slices.Clone(essentialICMPv4)},
			Verdict: ir.Accept, Comment: "essential:icmp",
		},
		{
			Match: ir.Match{NFProto: ir.IPv4, L4Proto: ir.UDP,
				SPorts: []ir.PortRange{{From: 67, To: 67}}, DPorts: []ir.PortRange{{From: 68, To: 68}}},
			Verdict: ir.Accept, Comment: "essential:dhcpv4-client",
		},
		{
			Match: ir.Match{NFProto: ir.IPv6, L4Proto: ir.UDP,
				SPorts: []ir.PortRange{{From: 547, To: 547}}, DPorts: []ir.PortRange{{From: 546, To: 546}}},
			Verdict: ir.Accept, Comment: "essential:dhcpv6-client",
		},
	}
}

// safeEntry renders one safe-list entry: a set per family that has sources,
// and per family one accept rule per protocol (or one all-traffic rule when
// neither proto nor ports are given).
func safeEntry(e config.SafeEntry) ([]ir.Set, []ir.Rule, error) {
	if len(e.Sources) == 0 {
		return nil, nil, fmt.Errorf("no sources")
	}
	var v4, v6 []netip.Prefix
	for _, s := range e.Sources {
		p, err := parseSource(s)
		if err != nil {
			return nil, nil, err
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	var protos []string
	switch e.Proto {
	case "":
		if len(e.Ports) > 0 {
			protos = []string{ir.TCP, ir.UDP}
		} else {
			protos = []string{""}
		}
	case ir.TCP, ir.UDP:
		protos = []string{e.Proto}
	default:
		return nil, nil, fmt.Errorf("invalid proto %q (want tcp, udp or empty)", e.Proto)
	}
	ports, err := portRanges(e.Ports)
	if err != nil {
		return nil, nil, err
	}

	var sets []ir.Set
	var rules []ir.Rule
	for _, fam := range []ir.Family{ir.IPv4, ir.IPv6} {
		src := v4
		if fam == ir.IPv6 {
			src = v6
		}
		if len(src) == 0 {
			continue
		}
		elems, err := normalize(src, fam, nil)
		if err != nil {
			return nil, nil, err
		}
		name := SafeSetName(e.Name, fam)
		sets = append(sets, ir.Set{Name: name, Family: fam, Size: SetSize(len(elems)), Elements: elems})
		for _, proto := range protos {
			rules = append(rules, ir.Rule{
				Match:   ir.Match{SrcSet: name, L4Proto: proto, DPorts: slices.Clone(ports)},
				Verdict: ir.Accept,
				Counter: true,
				Comment: comment("safe:" + e.Name),
			})
		}
	}
	return sets, rules, nil
}

func parseSource(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid source %q: %v", s, err)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid source %q: %v", s, err)
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid source %q: zones are not supported", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// policy renders one policy's chain and its jump rules for the inbound chain.
// It returns the names of the lists the chain references.
func policy(pi PolicyInput, ls map[string]lists.List) (ir.Chain, []ir.Rule, []string, error) {
	p := pi.Policy
	chain := ir.Chain{Name: PolicyChainName(p.Name)}
	var defVerdict ir.Verdict
	switch p.Mode {
	case config.PolicyAllowListed:
		defVerdict = ir.Drop
	case config.PolicyDenyListed:
		defVerdict = ir.Accept
	default:
		return chain, nil, nil, fmt.Errorf("invalid mode %q", p.Mode)
	}

	var jumps []ir.Rule
	for _, pp := range []struct {
		proto string
		ports []config.PortRange
	}{{ir.TCP, p.Ports.TCP}, {ir.UDP, p.Ports.UDP}} {
		if len(pp.ports) == 0 {
			continue
		}
		ports, err := portRanges(pp.ports)
		if err != nil {
			return chain, nil, nil, fmt.Errorf("ports.%s: %w", pp.proto, err)
		}
		jumps = append(jumps, ir.Rule{
			Match:   ir.Match{CtDirectionOriginal: true, L4Proto: pp.proto, DPorts: ports},
			Verdict: ir.Jump,
			Target:  chain.Name,
			Comment: comment("policy:" + p.Name),
		})
	}
	if len(jumps) == 0 {
		return chain, nil, nil, fmt.Errorf("policy has no ports")
	}

	switch pi.State {
	case FailedClosed:
		chain.Rules = []ir.Rule{{Verdict: ir.Drop, Counter: true, Comment: comment("policy:" + p.Name + " failed closed")}}
		return chain, jumps, nil, nil
	case FailedOpen:
		chain.Rules = []ir.Rule{{Verdict: ir.Accept, Counter: true, Comment: comment("policy:" + p.Name + " failed open")}}
		return chain, jumps, nil, nil
	case FailedClosedNew:
		chain.Rules = []ir.Rule{
			{Match: ir.Match{CtStates: []string{"established", "related"}}, Verdict: ir.Accept, Counter: true,
				Comment: comment("policy:" + p.Name + " failed closed (established kept)")},
			{Verdict: ir.Drop, Counter: true, Comment: comment("policy:" + p.Name + " failed closed (new)")},
		}
		return chain, jumps, nil, nil
	case Enforcing:
	default:
		return chain, nil, nil, fmt.Errorf("invalid policy state %d", pi.State)
	}

	var used []string
	addLists := func(kind string, names []string, v ir.Verdict) error {
		seen := map[string]bool{}
		for _, l := range names {
			if seen[l] {
				continue
			}
			seen[l] = true
			if _, ok := ls[l]; !ok {
				return fmt.Errorf("%s list %q not found", kind, l)
			}
			used = append(used, l)
			for _, fam := range []ir.Family{ir.IPv4, ir.IPv6} {
				chain.Rules = append(chain.Rules, ir.Rule{
					Match:   ir.Match{SrcSet: ListSetName(l, fam)},
					Verdict: v,
					Counter: true,
					Comment: comment(fmt.Sprintf("policy:%s %s %s", p.Name, kind, l)),
				})
			}
		}
		return nil
	}
	// Deny beats allow (spec section 5): all deny rules first.
	if err := addLists("deny", p.Deny, ir.Drop); err != nil {
		return chain, nil, nil, err
	}
	if err := addLists("allow", p.Allow, ir.Accept); err != nil {
		return chain, nil, nil, err
	}
	chain.Rules = append(chain.Rules, ir.Rule{
		Verdict: defVerdict,
		Counter: true,
		Comment: comment(fmt.Sprintf("policy:%s default %s", p.Name, defVerdict)),
	})
	return chain, jumps, used, nil
}

// portRanges converts, sorts and merges overlapping or adjacent ranges
// (anonymous interval sets must not contain overlapping elements).
func portRanges(in []config.PortRange) ([]ir.PortRange, error) {
	if len(in) == 0 {
		return nil, nil
	}
	rs := make([]ir.PortRange, 0, len(in))
	for _, r := range in {
		if r.From == 0 || r.To < r.From {
			return nil, fmt.Errorf("invalid port range %s", r)
		}
		rs = append(rs, ir.PortRange{From: r.From, To: r.To})
	}
	slices.SortFunc(rs, func(a, b ir.PortRange) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	out := rs[:1]
	for _, r := range rs[1:] {
		last := &out[len(out)-1]
		if uint32(r.From) <= uint32(last.To)+1 {
			last.To = max(last.To, r.To)
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// setExpires returns the expiries of elems (nil if none expires).
func setExpires(elems []netip.Prefix, exp map[netip.Prefix]time.Time) map[netip.Prefix]time.Time {
	if len(exp) == 0 {
		return nil
	}
	var out map[netip.Prefix]time.Time
	for _, p := range elems {
		if t, ok := exp[p]; ok {
			if out == nil {
				out = map[netip.Prefix]time.Time{}
			}
			out[p] = t
		}
	}
	return out
}

// normalize copies, family-checks, masks, sorts and removes prefixes contained
// in another one, so the result is valid for an interval set without
// auto-merge (decision D6). Lists are normalized upstream; this is defensive.
// A contained prefix that would outlive its container (exp: per-prefix
// expiries, see lists.List) is an error, since dropping it would end its
// membership early; lists.NormalizeEntries never produces that. Expired
// entries are kept: the caller filters them (lists.List.Unexpired), and
// emitters never write an expired element.
func normalize(in []netip.Prefix, fam ir.Family, exp map[netip.Prefix]time.Time) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			return nil, fmt.Errorf("invalid prefix %v", p)
		}
		if is4 := p.Addr().Is4(); is4 != (fam == ir.IPv4) {
			return nil, fmt.Errorf("prefix %v in the IPv%d set", p, fam)
		}
		if p.Addr().Zone() != "" {
			return nil, fmt.Errorf("prefix %v has a zone", p)
		}
		out = append(out, p.Masked())
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	// After sorting by (addr, bits), a prefix contained in an earlier kept one
	// always follows it; disjoint prefixes never interleave.
	kept := out[:0]
	for _, p := range out {
		if len(kept) > 0 && kept[len(kept)-1].Contains(p.Addr()) {
			k := kept[len(kept)-1]
			if ke, ok := exp[k]; ok {
				if pe, ok := exp[p]; !ok || pe.After(ke) {
					return nil, fmt.Errorf("%v (expiring) contains %v, which expires later or never (list not normalized)", k, p)
				}
			}
			continue
		}
		kept = append(kept, p)
	}
	return kept, nil
}

// comment truncates s to the kernel's comment limit on a rune boundary.
func comment(s string) string {
	if len(s) <= maxCommentLen {
		return s
	}
	cut := maxCommentLen
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}
