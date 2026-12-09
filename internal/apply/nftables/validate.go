package nftables

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// maxCommentLen is nft's limit for a rule comment.
const maxCommentLen = 128

// maxNameLen is NFT_NAME_MAXLEN - 1 (kernel >= 4.14).
const maxNameLen = 255

// identRE is nft's identifier syntax (scanner.l: identifier).
var identRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_./-]*$`)

// checkStructure validates rs without touching the kernel. It reports all
// problems found, joined.
func checkStructure(rs *ir.Ruleset) error {
	if rs == nil {
		return errors.New("nil ruleset")
	}
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	name := func(kind, n string) {
		switch {
		case n == "":
			add("%s name is empty", kind)
		case len(n) > maxNameLen:
			add("%s name %q longer than %d bytes", kind, n, maxNameLen)
		case !identRE.MatchString(n):
			add("%s name %q is not a valid nft identifier", kind, n)
		}
	}
	name("table", rs.Table)

	fams := map[string]ir.Family{}
	for _, s := range rs.Sets {
		name("set", s.Name)
		if strings.HasPrefix(s.Name, "__") {
			add("set %q: names starting with __ are reserved for anonymous sets", s.Name)
		}
		if _, dup := fams[s.Name]; dup {
			add("set %q defined twice", s.Name)
		}
		fams[s.Name] = s.Family
		if s.Family != ir.IPv4 && s.Family != ir.IPv6 {
			add("set %q: invalid family %d", s.Name, s.Family)
			continue
		}
		if s.Size > 0 && uint64(2*len(s.Elements)+1) > uint64(s.Size) {
			add("set %q: %d prefixes need up to %d interval elements, more than size %d", s.Name, len(s.Elements), 2*len(s.Elements)+1, s.Size)
		}
		if len(s.Expires) > 0 {
			in := make(map[netip.Prefix]bool, len(s.Elements))
			for _, p := range s.Elements {
				in[p] = true
			}
			for p := range s.Expires {
				if !in[p] {
					add("set %q: expiry for %v, which is not an element", s.Name, p)
				}
			}
		}
		ps := slices.Clone(s.Elements)
		bad := false
		for _, p := range ps {
			switch {
			case !p.IsValid():
				add("set %q: invalid prefix %v", s.Name, p)
				bad = true
			case (s.Family == ir.IPv4) != p.Addr().Is4():
				add("set %q (ipv%d): element %v has the wrong family", s.Name, s.Family, p)
				bad = true
			case p.Addr().Zone() != "":
				add("set %q: element %v has a zone", s.Name, p)
				bad = true
			}
		}
		if bad {
			continue
		}
		slices.SortFunc(ps, func(a, b netip.Prefix) int { return a.Masked().Addr().Compare(b.Masked().Addr()) })
		for i := 1; i < len(ps); i++ {
			prev, cur := prefixRange(ps[i-1]), prefixRange(ps[i])
			if bytes.Compare(cur.first, prev.last) <= 0 {
				add("set %q: elements %v and %v overlap (sets are not auto-merged)", s.Name, ps[i-1], ps[i])
			}
		}
	}

	chains := map[string]*ir.Chain{}
	bases := 0
	for i := range rs.Chains {
		c := &rs.Chains[i]
		name("chain", c.Name)
		if c.Name == MetaChain {
			add("chain name %q is reserved for the generation marker", MetaChain)
		}
		if _, dup := chains[c.Name]; dup {
			add("chain %q defined twice", c.Name)
		}
		chains[c.Name] = c
		if c.Hook != "" {
			bases++
			if _, ok := hookNums[c.Hook]; !ok {
				add("chain %q: unsupported hook %q", c.Name, c.Hook)
			}
			if c.Policy != ir.Accept && c.Policy != ir.Drop && c.Policy != ir.None {
				add("chain %q: invalid policy %q", c.Name, c.Policy)
			}
		} else if c.Policy != ir.None {
			add("chain %q: a regular chain cannot have a policy", c.Name)
		}
	}
	if bases == 0 {
		add("ruleset has no base chain")
	}

	for _, c := range rs.Chains {
		for i, r := range c.Rules {
			where := fmt.Sprintf("chain %q rule %d", c.Name, i)
			for _, err := range checkRule(r, fams, chains) {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
			}
		}
	}
	if err := checkLoops(rs, chains); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func checkRule(r ir.Rule, fams map[string]ir.Family, chains map[string]*ir.Chain) []error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	m := r.Match
	if len(m.IIF) >= unix.IFNAMSIZ {
		add("interface name %q too long", m.IIF)
	}
	if m.NFProto != 0 && m.NFProto != ir.IPv4 && m.NFProto != ir.IPv6 {
		add("invalid nfproto %d", m.NFProto)
	}
	for _, s := range m.CtStates {
		if _, ok := ctStateBit(s); !ok {
			add("unknown ct state %q", s)
		}
	}
	if m.SrcSet != "" {
		fam, ok := fams[m.SrcSet]
		switch {
		case !ok:
			add("set %q does not exist", m.SrcSet)
		case m.NFProto != 0 && m.NFProto != fam:
			add("nfproto ipv%d conflicts with ipv%d set %q", m.NFProto, fam, m.SrcSet)
		}
	}
	if m.L4Proto != "" {
		if _, ok := l4ProtoNum[m.L4Proto]; !ok {
			add("unknown l4 protocol %q", m.L4Proto)
		}
	}
	tcpudp := m.L4Proto == ir.TCP || m.L4Proto == ir.UDP
	if (len(m.SPorts) > 0 || len(m.DPorts) > 0) && !tcpudp {
		add("ports need l4 protocol tcp or udp")
	}
	for _, prs := range [][]ir.PortRange{m.SPorts, m.DPorts} {
		sorted := slices.Clone(prs)
		slices.SortFunc(sorted, func(a, b ir.PortRange) int { return cmp.Compare(a.From, b.From) })
		for i, pr := range sorted {
			if pr.From > pr.To {
				add("invalid port range %d-%d", pr.From, pr.To)
			}
			if i > 0 && pr.From <= sorted[i-1].To {
				add("overlapping port ranges %d-%d and %d-%d", sorted[i-1].From, sorted[i-1].To, pr.From, pr.To)
			}
		}
	}
	if len(m.ICMPTypes) > 0 {
		table := icmpTypeTable(m.L4Proto)
		if table == nil {
			add("icmp types need l4 protocol icmp or icmpv6")
		} else {
			fam := icmpFamily(m.L4Proto)
			if m.NFProto != 0 && m.NFProto != fam {
				add("nfproto ipv%d conflicts with %s", m.NFProto, m.L4Proto)
			}
			if m.SrcSet != "" && fams[m.SrcSet] != 0 && fams[m.SrcSet] != fam {
				add("set %q (ipv%d) conflicts with %s", m.SrcSet, fams[m.SrcSet], m.L4Proto)
			}
			seen := map[string]bool{}
			for _, t := range m.ICMPTypes {
				if _, ok := table[t]; !ok {
					add("unknown %s type %q", m.L4Proto, t)
				}
				if seen[t] {
					add("duplicate %s type %q", m.L4Proto, t)
				}
				seen[t] = true
			}
		}
	}
	switch r.Verdict {
	case ir.Accept, ir.Drop, ir.Return, ir.None:
		if r.Target != "" {
			add("target %q without jump", r.Target)
		}
	case ir.Jump:
		t, ok := chains[r.Target]
		switch {
		case r.Target == "":
			add("jump without target")
		case !ok:
			add("jump target chain %q does not exist", r.Target)
		case t.Hook != "":
			add("jump target %q is a base chain", r.Target)
		}
	default:
		add("unknown verdict %q", r.Verdict)
	}
	if l := r.Log; l != nil {
		if l.Rate == 0 || l.Burst == 0 {
			add("log needs a rate and burst")
		}
		if len(l.Prefix) > ir.MaxLogPrefix {
			add("log prefix longer than %d bytes", ir.MaxLogPrefix)
		}
		if strings.ContainsRune(l.Prefix, 0) || !textSafe(l.Prefix) {
			add("log prefix %q contains a quote, backslash or control character", l.Prefix)
		}
		if r.Verdict != ir.None {
			add("a log rule has no verdict")
		}
	}
	if len(r.Comment) > maxCommentLen {
		add("comment longer than %d bytes", maxCommentLen)
	}
	if strings.ContainsRune(r.Comment, 0) {
		add("comment contains a NUL byte")
	} else if !textSafe(r.Comment) {
		add("comment %q contains a quote, backslash or control character", r.Comment)
	}
	if !textSafe(m.IIF) {
		add("interface name %q contains a quote, backslash or control character", m.IIF)
	}
	return errs
}

// textSafe reports whether s can be printed inside an nft double-quoted
// string (render.Text, used for the `nft -c` check) without escaping: nft's
// scanner has no escape sequences, so a quote ends the string and a newline
// ends the command. Comments and interface names are built from validated
// names; this check keeps a future source of such strings from injecting
// nft commands into the text the check runs.
func textSafe(s string) bool {
	for _, r := range s {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// checkLoops rejects jump cycles (the kernel would reject them with ELOOP).
func checkLoops(rs *ir.Ruleset, chains map[string]*ir.Chain) error {
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var visit func(string) error
	visit = func(n string) error {
		color[n] = grey
		c := chains[n]
		if c != nil {
			for _, r := range c.Rules {
				if r.Verdict != ir.Jump || chains[r.Target] == nil {
					continue
				}
				switch color[r.Target] {
				case grey:
					return fmt.Errorf("jump loop through chain %q", r.Target)
				case white:
					if err := visit(r.Target); err != nil {
						return err
					}
				}
			}
		}
		color[n] = black
		return nil
	}
	for _, c := range rs.Chains {
		if color[c.Name] == white {
			if err := visit(c.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// nftCheck runs `nft -c -f -` on text. The table is added and deleted first
// unless the text already does so, so the check models a full replacement.
func nftCheck(ctx context.Context, nftPath, table, text string) error {
	del := "delete table inet " + table + "\n"
	if !strings.Contains(text, del) {
		text = "add table inet " + table + "\n" + del + text
	}
	cmd := exec.CommandContext(ctx, nftPath, "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(text)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft -c: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
