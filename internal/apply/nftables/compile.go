package nftables

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// program is a Ruleset compiled to google/nftables objects. It is pure data:
// building it touches no kernel state, so the IR -> expression translation is
// unit-testable without privileges.
type program struct {
	table  *nft.Table
	sets   []setProgram
	chains []*nft.Chain
	rules  []ruleProgram
}

type setProgram struct {
	set *nft.Set
	// elems are the set's elements. For named (address) sets they are
	// encoded on first use, by elements(): the element path's deltas do
	// not need them.
	elems []nft.SetElement
	// prefixes, expires and now are what a named set's elements are
	// encoded from.
	prefixes []netip.Prefix
	expires  map[netip.Prefix]time.Time
	now      time.Time
}

// elements returns sp's elements, encoding them on first use.
func (sp *setProgram) elements() []nft.SetElement {
	if sp.elems == nil && len(sp.prefixes) > 0 {
		sp.elems = prefixesToElements(sp.prefixes, sp.expires, sp.now)
	}
	return sp.elems
}

// elementCount returns len(sp.elements()) without encoding them.
func (sp *setProgram) elementCount() int {
	if sp.elems != nil || len(sp.prefixes) == 0 {
		return len(sp.elems)
	}
	n := 2 * len(sp.prefixes)
	zeroStart := false
	for _, p := range sp.prefixes {
		if reachesTop(p) {
			n-- // no end element
		}
		zeroStart = zeroStart || p.Masked().Addr().IsUnspecified()
	}
	if !zeroStart {
		n++ // nft's leading end element at the zero key
	}
	return n
}

// reachesTop reports whether p's last address is the top of the key space
// (all ones), i.e. its network bits are all set.
func reachesTop(p netip.Prefix) bool {
	a := p.Masked().Addr()
	var b []byte
	if a.Is4() {
		b4 := a.As4()
		b = b4[:]
	} else {
		b16 := a.As16()
		b = b16[:]
	}
	for i := 0; i < p.Bits(); i++ {
		if b[i/8]&(0x80>>(i%8)) == 0 {
			return false
		}
	}
	return true
}

type ruleProgram struct {
	chain    string
	exprs    []expr.Any
	userData []byte
	// anon are the anonymous (constant) sets the rule's lookups reference.
	// They are added to the batch immediately before the rule.
	anon []setProgram
}

// compiler carries per-ruleset state: set families and the set ID counter.
// Set IDs identify sets created in the same batch (NFTA_SET_ID /
// NFTA_LOOKUP_SET_ID); they are assigned here for every set so that the
// library's process-global allocator is never used and output is
// deterministic.
type compiler struct {
	table  *nft.Table
	fams   map[string]ir.Family
	setIDs map[string]uint32
	nextID uint32
}

func (c *compiler) allocID() uint32 {
	c.nextID++
	return c.nextID
}

// compile translates rs (plus the generation marker) to a program. It
// assumes nothing about validity beyond what it needs to translate:
// referenced sets must exist (their family decides ip vs ip6 saddr). Other
// errors (e.g. a jump to a missing chain) are left for the kernel to reject,
// atomically.
//
// Expiring set elements (ir.Set.Expires) get per-element timeouts relative
// to now, and their sets the timeout flag. rs must not contain elements
// that expired at or before now (callers apply ir.Unexpired with the same
// now).
func compile(rs *ir.Ruleset, generation string, now time.Time) (*program, error) {
	if rs == nil {
		return nil, fmt.Errorf("nil ruleset")
	}
	t := &nft.Table{Name: rs.Table, Family: nft.TableFamilyINet}
	c := &compiler{table: t, fams: map[string]ir.Family{}, setIDs: map[string]uint32{}}
	p := &program{table: t}

	for _, s := range rs.Sets {
		keyType := nft.TypeIPAddr
		if s.Family == ir.IPv6 {
			keyType = nft.TypeIP6Addr
		}
		id := c.allocID()
		c.fams[s.Name] = s.Family
		c.setIDs[s.Name] = id
		p.sets = append(p.sets, setProgram{
			set: &nft.Set{
				Table:      t,
				ID:         id,
				Name:       s.Name,
				KeyType:    keyType,
				Interval:   true,
				HasTimeout: s.HasTimeouts(),
				Size:       s.Size,
				Comment:    s.Comment,
			},
			prefixes: s.Elements,
			expires:  s.Expires,
			now:      now,
		})
	}

	for _, ch := range rs.Chains {
		nc := &nft.Chain{Name: ch.Name, Table: t}
		if ch.Hook != "" {
			num, ok := hookNums[ch.Hook]
			if !ok {
				return nil, fmt.Errorf("chain %q: unsupported hook %q", ch.Name, ch.Hook)
			}
			pol := nft.ChainPolicyAccept
			if ch.Policy == ir.Drop {
				pol = nft.ChainPolicyDrop
			}
			nc.Type = nft.ChainTypeFilter
			nc.Hooknum = nft.ChainHookRef(nft.ChainHook(num))
			nc.Priority = nft.ChainPriorityRef(nft.ChainPriority(ch.Priority))
			nc.Policy = &pol
		}
		p.chains = append(p.chains, nc)
	}
	p.chains = append(p.chains, &nft.Chain{Name: MetaChain, Table: t})

	for _, ch := range rs.Chains {
		for i, r := range ch.Rules {
			rp, err := c.rule(ch.Name, r)
			if err != nil {
				return nil, fmt.Errorf("chain %q rule %d: %w", ch.Name, i, err)
			}
			p.rules = append(p.rules, rp)
		}
	}
	p.rules = append(p.rules, ruleProgram{
		chain:    MetaChain,
		exprs:    []expr.Any{&expr.Verdict{Kind: expr.VerdictReturn}},
		userData: userdata.AppendString(nil, userdata.TypeComment, markerPrefix+generation),
	})
	return p, nil
}

// Expression helpers. Every load goes to register 1, like nft does.

func cmpEq(data []byte) *expr.Cmp {
	return &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: data}
}

func metaLoad(k expr.MetaKey) *expr.Meta { return &expr.Meta{Key: k, Register: 1} }

func payloadLoad(base expr.PayloadBase, off, n uint32) *expr.Payload {
	return &expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: base, Offset: off, Len: n}
}

func nfprotoMatch(f ir.Family) []expr.Any {
	return []expr.Any{metaLoad(expr.MetaKeyNFPROTO), cmpEq([]byte{nfProtoNum[f]})}
}

// rule compiles one rule. Statement order matches render.RuleText: iif, fib,
// meta nfproto, saddr set, ct direction, ct state, l4 match, counter,
// verdict; the comment goes to userdata. For each statement the bytecode is
// what nft generates for the same text (including the implicit
// `meta nfproto` / `meta l4proto` dependencies and the merged 4-byte load
// for `sport X dport Y`), so a netlink-applied table lists like one loaded
// with `nft -f`.
func (c *compiler) rule(chain string, r ir.Rule) (ruleProgram, error) {
	rp := ruleProgram{chain: chain}
	m := r.Match
	var e []expr.Any
	var netKnown ir.Family // address family already pinned by a nfproto match

	if m.IIF != "" {
		if len(m.IIF) >= unix.IFNAMSIZ {
			return rp, fmt.Errorf("interface name %q too long", m.IIF)
		}
		name := make([]byte, unix.IFNAMSIZ)
		copy(name, m.IIF)
		e = append(e, metaLoad(expr.MetaKeyIIFNAME), cmpEq(name))
	}
	if m.FibDaddrLocal {
		e = append(e,
			&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
			cmpEq(binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)))
	}
	icmp := m.L4Proto == ir.ICMP || m.L4Proto == ir.ICMPv6
	icmpTyped := icmp && len(m.ICMPTypes) > 0
	if m.NFProto != 0 && m.SrcSet == "" && !icmpTyped {
		if _, ok := nfProtoNum[m.NFProto]; !ok {
			return rp, fmt.Errorf("invalid nfproto %d", m.NFProto)
		}
		e = append(e, nfprotoMatch(m.NFProto)...)
		netKnown = m.NFProto
	}
	if m.SrcSet != "" {
		fam, ok := c.fams[m.SrcSet]
		if !ok {
			return rp, fmt.Errorf("unknown set %q", m.SrcSet)
		}
		if netKnown != fam {
			e = append(e, nfprotoMatch(fam)...)
			netKnown = fam
		}
		if fam == ir.IPv6 {
			e = append(e, payloadLoad(expr.PayloadBaseNetworkHeader, 8, 16))
		} else {
			e = append(e, payloadLoad(expr.PayloadBaseNetworkHeader, 12, 4))
		}
		e = append(e, &expr.Lookup{SourceRegister: 1, SetName: m.SrcSet, SetID: c.setIDs[m.SrcSet]})
	}
	if m.CtDirectionOriginal {
		e = append(e, &expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION}, cmpEq([]byte{0})) // IP_CT_DIR_ORIGINAL
	}
	if len(m.CtStates) > 0 {
		var mask uint32
		for _, s := range m.CtStates {
			b, ok := ctStateBit(s)
			if !ok {
				return rp, fmt.Errorf("unknown ct state %q", s)
			}
			mask |= b
		}
		e = append(e,
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
				Mask: binaryutil.NativeEndian.PutUint32(mask), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)})
	}

	if m.L4Proto != "" {
		num, ok := l4ProtoNum[m.L4Proto]
		if !ok {
			return rp, fmt.Errorf("unknown l4 protocol %q", m.L4Proto)
		}
		switch {
		case icmpTyped:
			if fam := icmpFamily(m.L4Proto); netKnown != fam {
				e = append(e, nfprotoMatch(fam)...)
			}
			e = append(e, metaLoad(expr.MetaKeyL4PROTO), cmpEq([]byte{num}),
				payloadLoad(expr.PayloadBaseTransportHeader, 0, 1))
			table := icmpTypeTable(m.L4Proto)
			vals := make([][]byte, len(m.ICMPTypes))
			for i, n := range m.ICMPTypes {
				v, ok := table[n]
				if !ok {
					return rp, fmt.Errorf("unknown %s type %q", m.L4Proto, n)
				}
				vals[i] = []byte{v}
			}
			if len(vals) == 1 {
				e = append(e, cmpEq(vals[0]))
			} else {
				kt := nft.TypeICMPType
				if m.L4Proto == ir.ICMPv6 {
					kt = nft.TypeICMP6Type
				}
				elems := make([]nft.SetElement, len(vals))
				for i, v := range vals {
					elems[i] = nft.SetElement{Key: v}
				}
				e = append(e, c.anonLookup(&rp, kt, false, elems))
			}
		case (m.L4Proto == ir.TCP || m.L4Proto == ir.UDP) && (len(m.SPorts) > 0 || len(m.DPorts) > 0):
			e = append(e, metaLoad(expr.MetaKeyL4PROTO), cmpEq([]byte{num}))
			if len(m.SPorts) == 1 && len(m.DPorts) == 1 && single(m.SPorts[0]) && single(m.DPorts[0]) {
				// nft merges adjacent payload compares: sport+dport as one 4-byte load.
				e = append(e, payloadLoad(expr.PayloadBaseTransportHeader, 0, 4),
					cmpEq(append(portKey(m.SPorts[0].From), portKey(m.DPorts[0].From)...)))
				break
			}
			if len(m.SPorts) > 0 {
				e = append(e, payloadLoad(expr.PayloadBaseTransportHeader, 0, 2))
				pe, err := c.portMatch(&rp, m.SPorts)
				if err != nil {
					return rp, err
				}
				e = append(e, pe)
			}
			if len(m.DPorts) > 0 {
				e = append(e, payloadLoad(expr.PayloadBaseTransportHeader, 2, 2))
				pe, err := c.portMatch(&rp, m.DPorts)
				if err != nil {
					return rp, err
				}
				e = append(e, pe)
			}
		default:
			if len(m.SPorts) > 0 || len(m.DPorts) > 0 {
				return rp, fmt.Errorf("ports need l4 protocol tcp or udp, not %q", m.L4Proto)
			}
			e = append(e, metaLoad(expr.MetaKeyL4PROTO), cmpEq([]byte{num}))
		}
	} else if len(m.SPorts) > 0 || len(m.DPorts) > 0 || len(m.ICMPTypes) > 0 {
		return rp, fmt.Errorf("ports/icmp types without l4 protocol")
	}

	if r.Counter {
		e = append(e, &expr.Counter{})
	}
	if l := r.Log; l != nil {
		if l.Rate == 0 || l.Burst == 0 {
			return rp, fmt.Errorf("log needs a rate and burst")
		}
		if len(l.Prefix) > ir.MaxLogPrefix {
			return rp, fmt.Errorf("log prefix longer than %d bytes", ir.MaxLogPrefix)
		}
		e = append(e,
			&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(l.Rate), Unit: expr.LimitTimeSecond, Burst: l.Burst},
			&expr.Log{
				Key:     1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_SNAPLEN,
				Group:   l.Group,
				Data:    []byte(l.Prefix),
				Snaplen: l.Snaplen,
			})
	}
	switch r.Verdict {
	case ir.Accept:
		e = append(e, &expr.Verdict{Kind: expr.VerdictAccept})
	case ir.Drop:
		e = append(e, &expr.Verdict{Kind: expr.VerdictDrop})
	case ir.Return:
		e = append(e, &expr.Verdict{Kind: expr.VerdictReturn})
	case ir.Jump:
		if r.Target == "" {
			return rp, fmt.Errorf("jump without target")
		}
		e = append(e, &expr.Verdict{Kind: expr.VerdictJump, Chain: r.Target})
	case ir.None:
	default:
		return rp, fmt.Errorf("unknown verdict %q", r.Verdict)
	}
	rp.exprs = e
	if r.Comment != "" {
		if len(r.Comment) > maxCommentLen {
			return rp, fmt.Errorf("comment longer than %d bytes", maxCommentLen)
		}
		rp.userData = userdata.AppendString(nil, userdata.TypeComment, r.Comment)
	}
	return rp, nil
}

func single(r ir.PortRange) bool { return r.From == r.To }

// portMatch matches register 1 (a 2-byte port) against ranges: cmp for one
// port, range for one range, an anonymous set otherwise (interval-flagged
// only if it contains a real range, like nft).
func (c *compiler) portMatch(rp *ruleProgram, prs []ir.PortRange) (expr.Any, error) {
	for _, pr := range prs {
		if pr.From > pr.To {
			return nil, fmt.Errorf("invalid port range %d-%d", pr.From, pr.To)
		}
	}
	if len(prs) == 1 {
		if single(prs[0]) {
			return cmpEq(portKey(prs[0].From)), nil
		}
		return &expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: portKey(prs[0].From), ToData: portKey(prs[0].To)}, nil
	}
	sorted := slices.Clone(prs)
	slices.SortFunc(sorted, func(a, b ir.PortRange) int { return int(a.From) - int(b.From) })
	interval := false
	for i, pr := range sorted {
		if !single(pr) {
			interval = true
		}
		if i > 0 && pr.From <= sorted[i-1].To {
			return nil, fmt.Errorf("overlapping port ranges %d-%d and %d-%d", sorted[i-1].From, sorted[i-1].To, pr.From, pr.To)
		}
	}
	var elems []nft.SetElement
	if interval {
		krs := make([]keyRange, len(sorted))
		for i, pr := range sorted {
			krs[i] = keyRange{first: portKey(pr.From), last: portKey(pr.To)}
		}
		elems = rangesToElements(krs)
	} else {
		for _, pr := range sorted {
			elems = append(elems, nft.SetElement{Key: portKey(pr.From)})
		}
	}
	return c.anonLookup(rp, nft.TypeInetService, interval, elems), nil
}

// anonLookup registers an anonymous constant set on rp and returns the
// lookup expression referencing it.
func (c *compiler) anonLookup(rp *ruleProgram, kt nft.SetDatatype, interval bool, elems []nft.SetElement) *expr.Lookup {
	id := c.allocID()
	s := &nft.Set{
		Table:     c.table,
		ID:        id,
		Name:      "__set%d",
		Anonymous: true,
		Constant:  true,
		Interval:  interval,
		KeyType:   kt,
	}
	rp.anon = append(rp.anon, setProgram{set: s, elems: elems})
	return &expr.Lookup{SourceRegister: 1, SetName: s.Name, SetID: id}
}
