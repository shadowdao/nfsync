package render

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/ir"
)

// elementsPerLine controls wrapping of set elements in the text output.
const elementsPerLine = 8

// Text prints rs as an `nft -f` script that atomically replaces the table:
//
//	add table inet <name>      (makes the delete valid when the table is absent)
//	delete table inet <name>
//	table inet <name> { ... }  (TextBody)
//
// nft -f loads the whole file as one transaction. The syntax is limited to
// what nftables 0.9.3 (Ubuntu 20.04, EL8) understands.
//
// Expiring set elements are printed with a timeout relative to the current
// time; see TextAt.
func Text(rs *ir.Ruleset) string { return TextAt(rs, time.Now()) }

// TextAt is Text with per-element timeouts relative to now: elements whose
// expiry (ir.Set.Expires) is at or before now are left out, the others are
// printed as `<prefix> timeout <expiry - now>` (rounded up to whole
// seconds), and sets with such elements get `flags interval,timeout`. The
// output is meant to be loaded right away.
func TextAt(rs *ir.Ruleset, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", rs.Table)
	fmt.Fprintf(&b, "delete table inet %s\n", rs.Table)
	b.WriteString(TextBodyAt(rs, now))
	return b.String()
}

// TextBody prints only the `table inet <name> { ... }` block, in a layout
// close to `nft list table inet <name>` (tabs, one property per line, a
// blank line between objects; nft >= 1.0 prints priority -150 as "mangle"
// and adds counter values, so a comparison still needs a normalizer).
// Within a rule, statements are printed in a fixed order: iifname, fib,
// meta nfproto, saddr set, ct direction, ct state, l4 match, counter,
// verdict, comment. Expiring set elements are printed relative to the
// current time; see TextAt.
func TextBody(rs *ir.Ruleset) string { return TextBodyAt(rs, time.Now()) }

// TextBodyAt is TextBody with per-element timeouts relative to now (see
// TextAt).
func TextBodyAt(rs *ir.Ruleset, now time.Time) string {
	rs = ir.Unexpired(rs, now)
	fams := make(map[string]ir.Family, len(rs.Sets))
	for _, s := range rs.Sets {
		fams[s.Name] = s.Family
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", rs.Table)
	n := 0
	sep := func() {
		if n > 0 {
			b.WriteString("\n")
		}
		n++
	}
	for _, s := range rs.Sets {
		sep()
		writeSet(&b, s, now)
	}
	for _, c := range rs.Chains {
		sep()
		fmt.Fprintf(&b, "\tchain %s {\n", c.Name)
		if c.Hook != "" {
			pol := c.Policy
			if pol == ir.None {
				pol = ir.Accept
			}
			fmt.Fprintf(&b, "\t\ttype filter hook %s priority %d; policy %s;\n", c.Hook, c.Priority, pol)
		}
		for _, r := range c.Rules {
			b.WriteString("\t\t")
			b.WriteString(RuleText(r, fams))
			b.WriteString("\n")
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func writeSet(b *strings.Builder, s ir.Set, now time.Time) {
	typ := "ipv4_addr"
	if s.Family == ir.IPv6 {
		typ = "ipv6_addr"
	}
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n", s.Name, typ)
	if s.Size > 0 {
		fmt.Fprintf(b, "\t\tsize %d\n", s.Size)
	}
	if s.HasTimeouts() {
		// Per-element timeouts only: no default timeout, so elements
		// without one stay until removed.
		b.WriteString("\t\tflags interval,timeout\n")
	} else {
		b.WriteString("\t\tflags interval\n")
	}
	// Set comments need nftables >= 0.9.7, so ir.Set.Comment is not printed.
	if len(s.Elements) > 0 {
		b.WriteString("\t\telements = { ")
		for i, p := range s.Elements {
			if i > 0 {
				b.WriteString(",")
				if i%elementsPerLine == 0 {
					b.WriteString("\n\t\t\t     ")
				} else {
					b.WriteString(" ")
				}
			}
			if p.IsSingleIP() {
				b.WriteString(p.Addr().String())
			} else {
				b.WriteString(p.String())
			}
			if t, ok := s.Expires[p]; ok {
				b.WriteString(" timeout ")
				b.WriteString(nftDuration(t.Sub(now)))
			}
		}
		b.WriteString(" }\n")
	}
	b.WriteString("\t}\n")
}

// RuleText prints one rule in nft syntax. fams maps set names to their
// family; a set missing from fams is assumed IPv6 if its name ends in "_v6".
func RuleText(r ir.Rule, fams map[string]ir.Family) string {
	m := r.Match
	var parts []string
	if m.IIF != "" {
		parts = append(parts, "iifname "+strconv.Quote(m.IIF))
	}
	if m.FibDaddrLocal {
		parts = append(parts, "fib daddr type local")
	}
	icmp := m.L4Proto == ir.ICMP || m.L4Proto == ir.ICMPv6
	if m.NFProto != 0 && m.SrcSet == "" && !(icmp && len(m.ICMPTypes) > 0) {
		parts = append(parts, fmt.Sprintf("meta nfproto ipv%d", m.NFProto))
	}
	if m.SrcSet != "" {
		fam, ok := fams[m.SrcSet]
		if !ok {
			fam = ir.IPv4
			if strings.HasSuffix(m.SrcSet, "_v6") {
				fam = ir.IPv6
			}
		}
		if fam == ir.IPv6 {
			parts = append(parts, "ip6 saddr @"+m.SrcSet)
		} else {
			parts = append(parts, "ip saddr @"+m.SrcSet)
		}
	}
	if m.CtDirectionOriginal {
		parts = append(parts, "ct direction original")
	}
	if len(m.CtStates) > 0 {
		parts = append(parts, "ct state "+strings.Join(m.CtStates, ","))
	}
	switch {
	case icmp && len(m.ICMPTypes) > 0:
		parts = append(parts, m.L4Proto+" type "+anonSet(m.ICMPTypes))
	case (m.L4Proto == ir.TCP || m.L4Proto == ir.UDP) && (len(m.SPorts) > 0 || len(m.DPorts) > 0):
		if len(m.SPorts) > 0 {
			parts = append(parts, m.L4Proto+" sport "+portSet(m.SPorts))
		}
		if len(m.DPorts) > 0 {
			parts = append(parts, m.L4Proto+" dport "+portSet(m.DPorts))
		}
	case m.L4Proto != "":
		parts = append(parts, "meta l4proto "+m.L4Proto)
	}
	if r.Counter {
		parts = append(parts, "counter")
	}
	if l := r.Log; l != nil {
		parts = append(parts, fmt.Sprintf("limit rate %d/second burst %d packets log prefix %s group %d snaplen %d",
			l.Rate, l.Burst, strconv.Quote(l.Prefix), l.Group, l.Snaplen))
	}
	switch r.Verdict {
	case ir.Jump:
		parts = append(parts, "jump "+r.Target)
	case ir.None:
	default:
		parts = append(parts, string(r.Verdict))
	}
	if r.Comment != "" {
		parts = append(parts, "comment "+strconv.Quote(comment(r.Comment)))
	}
	return strings.Join(parts, " ")
}

// nftDuration prints d, rounded up to whole seconds (at least 1s), in
// nft's time syntax (e.g. 1d2h3m4s), which nftables 0.9.3 parses.
func nftDuration(d time.Duration) string {
	secs := int64((d + time.Second - 1) / time.Second)
	secs = max(secs, 1)
	var b strings.Builder
	for _, u := range []struct {
		n    int64
		unit string
	}{{86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}} {
		if v := secs / u.n; v > 0 {
			fmt.Fprintf(&b, "%d%s", v, u.unit)
			secs -= v * u.n
		}
	}
	return b.String()
}

func portSet(rs []ir.PortRange) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		if r.From == r.To {
			s[i] = strconv.Itoa(int(r.From))
		} else {
			s[i] = fmt.Sprintf("%d-%d", r.From, r.To)
		}
	}
	return anonSet(s)
}

func anonSet(items []string) string {
	if len(items) == 1 {
		return items[0]
	}
	return "{ " + strings.Join(items, ", ") + " }"
}
