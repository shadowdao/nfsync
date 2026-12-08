package nftables

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Normalize returns a deep copy of rs in the normal form Current returns,
// so that drift detection can compare Normalize(desired) with Current():
//
//   - set comments are cleared (google/nftables v0.3.0 does not read them
//     back), set elements are sorted;
//   - per-element expiries (Set.Expires) are cleared: the kernel reports
//     only the time left, which cannot be compared exactly. Current does
//     not return them; Apply compares them separately (planElements);
//   - a base chain's empty policy becomes accept (what the kernel reports);
//   - in matches, an nfproto implied by SrcSet or by typed icmp/icmpv6 is
//     dropped; ct states are in canonical order (invalid, established,
//     related, new, untracked); port ranges are sorted; ICMP types are sorted
//     by type number.
//
// Sets and chains are sorted by name (see sortByName).
//
// The marker chain (MetaChain) is never part of the IR.
func Normalize(rs *ir.Ruleset) *ir.Ruleset {
	if rs == nil {
		return nil
	}
	out := &ir.Ruleset{Table: rs.Table}
	for _, s := range rs.Sets {
		s.Elements = slices.Clone(s.Elements)
		slices.SortFunc(s.Elements, func(a, b netip.Prefix) int { return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits()) })
		if len(s.Elements) == 0 {
			s.Elements = nil
		}
		s.Comment = ""
		s.Expires = nil
		out.Sets = append(out.Sets, s)
	}
	for _, c := range rs.Chains {
		if c.Hook != "" && c.Policy == ir.None {
			c.Policy = ir.Accept
		}
		var rules []ir.Rule
		if len(c.Rules) > 0 {
			rules = make([]ir.Rule, len(c.Rules))
		}
		for i, r := range c.Rules {
			r.Match.CtStates = slices.Clone(r.Match.CtStates)
			r.Match.SPorts = slices.Clone(r.Match.SPorts)
			r.Match.DPorts = slices.Clone(r.Match.DPorts)
			r.Match.ICMPTypes = slices.Clone(r.Match.ICMPTypes)
			normalizeMatch(&r.Match)
			rules[i] = r
		}
		c.Rules = rules
		out.Chains = append(out.Chains, c)
	}
	sortByName(out)
	return out
}

// sortByName puts rs's sets and chains in name order. Their order has no
// meaning to the kernel (lookups and jumps are by name), and the kernel
// lists them in creation order, which a full replace does not preserve
// (sets are created before the rules that use them; see replace.go).
func sortByName(rs *ir.Ruleset) {
	slices.SortStableFunc(rs.Sets, func(a, b ir.Set) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortStableFunc(rs.Chains, func(a, b ir.Chain) int { return cmp.Compare(a.Name, b.Name) })
}

// normalizeMatch puts m into normal form in place (see Normalize).
func normalizeMatch(m *ir.Match) {
	icmpTyped := (m.L4Proto == ir.ICMP || m.L4Proto == ir.ICMPv6) && len(m.ICMPTypes) > 0
	if m.SrcSet != "" || (icmpTyped && m.NFProto == icmpFamily(m.L4Proto)) {
		m.NFProto = 0
	}
	if len(m.CtStates) > 0 {
		var states []string
		for _, s := range ctStateBits {
			if slices.Contains(m.CtStates, s.name) {
				states = append(states, s.name)
			}
		}
		m.CtStates = states
	}
	byFrom := func(a, b ir.PortRange) int { return cmp.Compare(a.From, b.From) }
	slices.SortFunc(m.SPorts, byFrom)
	slices.SortFunc(m.DPorts, byFrom)
	if icmpTyped {
		t := icmpTypeTable(m.L4Proto)
		slices.SortFunc(m.ICMPTypes, func(a, b string) int { return cmp.Compare(t[a], t[b]) })
	}
	if len(m.SPorts) == 0 {
		m.SPorts = nil
	}
	if len(m.DPorts) == 0 {
		m.DPorts = nil
	}
	if len(m.ICMPTypes) == 0 {
		m.ICMPTypes = nil
	}
	if len(m.CtStates) == 0 {
		m.CtStates = nil
	}
}
