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

import "net/netip"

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
	Comment  string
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
}
