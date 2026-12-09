// Package ir is the backend-neutral intermediate representation of the
// ruleset nfsync enforces (spec decision D2).
//
// The renderer (internal/render) builds a Ruleset; emitters turn it into
// kernel state (internal/apply/nftables, via netlink) or text
// (internal/render: nft -f script for golden tests, dry runs and nft -c).
//
// The IR is deliberately small and closed: every Match field below must be
// supported by every emitter. Add a field only together with support in all
// emitters and tests.
//
// Layout produced by the renderer (decision D3/D4):
//
//	table inet <name> {
//	  set safe_<entry>_v4 / _v6        safe-list sources
//	  set list_<list>_v4 / _v6         remote lists, one pair per list
//	  chain prerouting { type filter hook prerouting priority -150; policy accept;
//	    fib daddr type local jump inbound }
//	  chain inbound {                   regular chain
//	    iif lo accept
//	    essentials (ICMP/ICMPv6/DHCP)  accept
//	    safe list entries              accept
//	    ct direction original + proto/dport -> jump pol_<policy>
//	    ct state established,related accept
//	    drop                           (only when default_inbound = drop)
//	  }
//	  chain pol_<policy> { deny sets -> drop; allow sets -> accept; default verdict }
//	}
package ir

import (
	"net/netip"
	"time"
)

// Family of a set's elements.
type Family int

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// Verdict of a rule.
type Verdict string

const (
	Accept Verdict = "accept"
	Drop   Verdict = "drop"
	Jump   Verdict = "jump"   // Rule.Target names the chain
	Return Verdict = "return" // unused by the renderer today; reserved
	None   Verdict = ""       // no verdict (e.g. counter only); reserved
)

// Ruleset is everything inside the one table nfsync owns (family inet).
type Ruleset struct {
	Table  string
	Sets   []Set
	Chains []Chain
}

// Set is a named interval set of addresses (flags interval, no auto-merge,
// decision D6). Elements are normalized: canonical, non-overlapping, sorted,
// all of the set's family.
type Set struct {
	Name     string
	Family   Family
	Size     uint32 // explicit set size; 0 = let the emitter pick
	Elements []netip.Prefix
	// Expires is the absolute expiry of the elements that have one (list
	// entries with `# expires=...`, spec 4.3); keys must be in Elements,
	// elements not in the map are permanent. Nil when nothing expires.
	//
	// Emitters: a set with at least one expiring element is created with
	// the timeout flag (`flags interval,timeout`; part of the set's
	// structure) and each such element gets a per-element timeout of
	// (expiry - now) at the time it is written, so the kernel removes it on
	// time even if the agent is not running. Elements whose expiry has
	// passed must never be written (a zero timeout would mean "permanent");
	// emitters apply Unexpired first.
	Expires map[netip.Prefix]time.Time `json:",omitempty"`
	Comment string
}

// HasTimeouts reports whether s has expiring elements (and therefore needs
// the timeout flag).
func (s *Set) HasTimeouts() bool { return len(s.Expires) > 0 }

// Unexpired returns rs without the set elements whose expiry is at or before
// now (and with those dropped from Expires; a set left without expiring
// elements gets Expires nil, so it loses the timeout flag). Sets without
// expiring elements are shared with rs, not copied; rs is not modified. It
// returns rs itself when nothing in it has expired at now.
func Unexpired(rs *Ruleset, now time.Time) *Ruleset {
	if rs == nil {
		return nil
	}
	expired := false
	for i := range rs.Sets {
		for _, t := range rs.Sets[i].Expires {
			if !t.After(now) {
				expired = true
				break
			}
		}
	}
	if !expired {
		return rs
	}
	out := *rs
	out.Sets = make([]Set, len(rs.Sets))
	for i, s := range rs.Sets {
		if !s.HasTimeouts() {
			out.Sets[i] = s
			continue
		}
		var exp map[netip.Prefix]time.Time
		elems := make([]netip.Prefix, 0, len(s.Elements))
		for _, p := range s.Elements {
			t, ok := s.Expires[p]
			if !ok {
				elems = append(elems, p)
				continue
			}
			if !t.After(now) {
				continue
			}
			if exp == nil {
				exp = make(map[netip.Prefix]time.Time, len(s.Expires))
			}
			exp[p] = t
			elems = append(elems, p)
		}
		if len(elems) == 0 {
			elems = nil
		}
		s.Elements, s.Expires = elems, exp
		out.Sets[i] = s
	}
	return &out
}

// Chain is a base chain (Hook != "") or a regular chain.
type Chain struct {
	Name     string
	Hook     string // "prerouting" for base chains, "" for regular chains
	Priority int    // base chains only
	Policy   Verdict
	Rules    []Rule
}

// L4 protocol names used in Match.L4Proto.
const (
	TCP    = "tcp"
	UDP    = "udp"
	ICMP   = "icmp"
	ICMPv6 = "icmpv6"
)

// Match is a conjunction: every set field must match. Zero values mean
// "don't care".
type Match struct {
	// IIF matches the input interface name (used for "lo").
	IIF string
	// FibDaddrLocal matches `fib daddr type local`.
	FibDaddrLocal bool
	// CtStates matches `ct state { ... }`, e.g. "established", "related".
	CtStates []string
	// CtDirectionOriginal matches `ct direction original`.
	CtDirectionOriginal bool
	// NFProto restricts the rule to one address family (`meta nfproto ipv4|ipv6`).
	// Zero means both. Implied by SrcSet's family when SrcSet is set.
	NFProto Family
	// L4Proto: "tcp" | "udp" | "icmp" | "icmpv6" | "".
	L4Proto string
	// SPorts / DPorts match source / destination ports (tcp/udp only). The
	// ranges are OR-ed. Empty = any.
	SPorts []PortRange
	DPorts []PortRange
	// ICMPTypes for L4Proto icmp/icmpv6, by nft name (e.g. "echo-request",
	// "nd-neighbor-solicit", "packet-too-big"). OR-ed. Empty = any.
	ICMPTypes []string
	// SrcSet matches the source address against a named set in this table
	// (`ip saddr @set` / `ip6 saddr @set`, chosen by the set's family).
	SrcSet string
}

// PortRange is an inclusive port range; single ports have From == To.
type PortRange struct{ From, To uint16 }

// Rule is a match plus a verdict.
type Rule struct {
	Match   Match
	Verdict Verdict
	// Target is the chain for Verdict == Jump.
	Target string
	// Counter adds a packet/byte counter to the rule.
	Counter bool
	// Comment is stored as the rule's userdata comment (max 128 bytes).
	Comment string
	// Log, when set, sends matching packets to an NFLOG group, rate-limited
	// in the kernel: `limit rate R/second burst B packets log prefix "P"
	// group G snaplen S`. The renderer puts such a rule, with no verdict,
	// just before a drop rule with the same match (drop logging).
	Log *Log
}

// Log is a rate-limited NFLOG statement.
type Log struct {
	Group   uint16
	Prefix  string // at most MaxLogPrefix bytes
	Snaplen uint32 // bytes of each packet copied to userspace
	Rate    uint32 // packets per second (> 0)
	Burst   uint32 // packets (> 0)
}

// MaxLogPrefix is the longest log prefix nftables accepts (NF_LOG_PREFIXLEN - 1).
const MaxLogPrefix = 127
