package revoke

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/render"
)

// Protocol numbers.
const (
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17
)

// View is the enforced state a verdict is evaluated against: what the
// renderer was given for one apply (safe list, policies with their
// staleness states, list contents).
type View struct {
	SafeList []config.SafeEntry
	Policies []PolicyView
	Lists    map[string]lists.List
}

// PolicyView is one rendered policy.
type PolicyView struct {
	Policy config.Policy
	State  render.PolicyState
}

// Verdict is what the ruleset does with a packet of an established flow in
// the original direction.
type Verdict int

const (
	// NoPolicy: no policy covers the port; established flows are accepted
	// by the generic ct established rule.
	NoPolicy Verdict = iota
	// Safe: a safe-list entry accepts it (evaluated before policies).
	Safe
	// Accept: the policy accepts it (allow list, deny_listed default, or
	// failed open).
	Accept
	// Drop: the policy drops it (deny list, allow_listed default, or
	// failed closed).
	Drop
)

func (v Verdict) String() string {
	return [...]string{"no-policy", "safe", "accept", "drop"}[v]
}

// prefixSet answers "is addr in any of these prefixes" in O(log n): the
// prefixes of each family are sorted by address with contained prefixes
// removed, so they are disjoint and the only candidate is the last prefix
// starting at or before addr.
type prefixSet struct{ v4, v6 []netip.Prefix }

func newPrefixSet(ps ...[]netip.Prefix) prefixSet {
	var s prefixSet
	for _, l := range ps {
		for _, p := range l {
			if !p.IsValid() {
				continue
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			p = p.Masked()
			if p.Addr().Is4() {
				s.v4 = append(s.v4, p)
			} else {
				s.v6 = append(s.v6, p)
			}
		}
	}
	s.v4, s.v6 = disjoint(s.v4), disjoint(s.v6)
	return s
}

func disjoint(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	out := ps[:0]
	for _, p := range ps {
		if len(out) > 0 && out[len(out)-1].Contains(p.Addr()) {
			continue // contained in (or equal to) the previous kept prefix
		}
		out = append(out, p)
	}
	return out
}

func (s *prefixSet) contains(a netip.Addr) bool {
	a = a.Unmap()
	ps := s.v6
	if a.Is4() {
		ps = s.v4
	}
	// First prefix starting after a; the candidate is the one before it.
	i, _ := slices.BinarySearchFunc(ps, a, func(p netip.Prefix, a netip.Addr) int {
		if p.Addr().Compare(a) <= 0 {
			return -1
		}
		return 1
	})
	return i > 0 && ps[i-1].Contains(a)
}

func (s *prefixSet) len() int { return len(s.v4) + len(s.v6) }

type portSet []config.PortRange

func (ps portSet) contains(port uint16) bool {
	for _, r := range ps {
		if port >= r.From && port <= r.To {
			return true
		}
	}
	return false
}

type safeRule struct {
	proto string // "", "tcp", "udp"
	ports portSet
	srcs  prefixSet
}

type policyEval struct {
	view        PolicyView
	tcp, udp    portSet
	deny, allow prefixSet
}

// evaluator mirrors the rendered ruleset's precedence (spec section 5) for
// one View: safe list, then the policy owning the port (deny, allow,
// default verdict; or the failed-closed/-open verdict).
type evaluator struct {
	safe []safeRule
	pols []policyEval
}

func newEvaluator(v *View) *evaluator {
	e := &evaluator{}
	for _, s := range v.SafeList {
		var srcs []netip.Prefix
		for _, src := range s.Sources {
			if p, ok := parsePrefix(src); ok {
				srcs = append(srcs, p)
			}
		}
		e.safe = append(e.safe, safeRule{proto: s.Proto, ports: s.Ports, srcs: newPrefixSet(srcs)})
	}
	for _, pv := range v.Policies {
		pe := policyEval{view: pv, tcp: pv.Policy.Ports.TCP, udp: pv.Policy.Ports.UDP}
		if pv.State == render.Enforcing {
			pe.deny = listSet(v.Lists, pv.Policy.Deny)
			pe.allow = listSet(v.Lists, pv.Policy.Allow)
		}
		e.pols = append(e.pols, pe)
	}
	return e
}

func listSet(ls map[string]lists.List, names []string) prefixSet {
	var all [][]netip.Prefix
	for _, n := range names {
		l := ls[n]
		all = append(all, l.V4, l.V6)
	}
	return newPrefixSet(all...)
}

// parsePrefix parses a safe-list source the way the renderer does
// (render.parseSource: surrounding space ignored, host bits masked), so a
// source the kernel accepts is never ignored here: an ignored safe-list
// source would make its flows look newly blocked and get them killed.
func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// policyFor returns the index of the policy owning proto/port, or -1.
// Validation (D11) guarantees at most one.
func (e *evaluator) policyFor(proto uint8, port uint16) int {
	for i := range e.pols {
		switch proto {
		case ProtoTCP:
			if e.pols[i].tcp.contains(port) {
				return i
			}
		case ProtoUDP:
			if e.pols[i].udp.contains(port) {
				return i
			}
		}
	}
	return -1
}

func (e *evaluator) isSafe(src netip.Addr, proto uint8, port uint16) bool {
	for i := range e.safe {
		r := &e.safe[i]
		switch r.proto {
		case "":
		case "tcp":
			if proto != ProtoTCP {
				continue
			}
		case "udp":
			if proto != ProtoUDP {
				continue
			}
		default:
			continue
		}
		if len(r.ports) > 0 && !r.ports.contains(port) {
			continue
		}
		if r.srcs.contains(src) {
			return true
		}
	}
	return false
}

// verdict evaluates a packet from src to local proto/port. It also returns
// the owning policy's index (-1 for NoPolicy; for Safe, the policy that
// owns the port if any).
func (e *evaluator) verdict(src netip.Addr, proto uint8, port uint16) (Verdict, int) {
	pi := e.policyFor(proto, port)
	if e.isSafe(src, proto, port) {
		return Safe, pi
	}
	if pi < 0 {
		return NoPolicy, -1
	}
	p := &e.pols[pi]
	switch p.view.State {
	case render.FailedClosed:
		return Drop, pi
	case render.FailedOpen:
		return Accept, pi
	case render.FailedClosedNew:
		// Only existing flows are evaluated, and their packets are still
		// accepted: nothing to revoke.
		return Accept, pi
	}
	if p.deny.contains(src) {
		return Drop, pi
	}
	if p.allow.contains(src) {
		return Accept, pi
	}
	if p.view.Policy.Mode == config.PolicyAllowListed {
		return Drop, pi
	}
	return Accept, pi
}

// newlyBlocked reports whether a flow that the old state let through is
// dropped by the new one. "Let through" includes NoPolicy (the generic ct
// established accept) and Safe. With no old state (baseline), nothing is
// newly blocked: no configuration ever granted the flow.
func newlyBlocked(oldE, newE *evaluator, src netip.Addr, proto uint8, port uint16) (bool, int) {
	nv, pi := newE.verdict(src, proto, port)
	if nv != Drop || oldE == nil {
		return false, pi
	}
	ov, _ := oldE.verdict(src, proto, port)
	return ov != Drop, pi
}
