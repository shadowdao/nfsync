package nftables

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	nft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/google/nftables/userdata"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// anonContents is an anonymous set's elements, needed to decode lookups.
type anonContents struct {
	interval bool
	elems    []nft.SetElement
}

// decodeRule turns a rule's expressions back into an ir.Rule. It
// understands exactly the patterns compile emits (which are also what nft
// emits for the equivalent text). Anything else yields an error describing
// the first unrecognized expression; the caller keeps what was decoded.
//
// The result is in normal form (see Normalize): implied nfproto matches are
// dropped, ct states, ports and ICMP types are in canonical order.
func decodeRule(exprs []expr.Any, ud []byte, anon map[string]anonContents) (ir.Rule, error) {
	var r ir.Rule
	if c, ok := userdata.GetString(ud, userdata.TypeComment); ok {
		r.Comment = c
	}
	m := &r.Match
	n := len(exprs)
	at := func(i int) expr.Any {
		if i < n {
			return exprs[i]
		}
		return nil
	}
	cmpAt := func(i int, op expr.CmpOp) (*expr.Cmp, bool) {
		c, ok := at(i).(*expr.Cmp)
		if !ok || c.Op != op || c.Register != 1 {
			return nil, false
		}
		return c, true
	}
	var l4num byte
	l4known := false
	for i := 0; i < n; {
		switch e := exprs[i].(type) {
		case *expr.Meta:
			c, ok := cmpAt(i+1, expr.CmpOpEq)
			if !ok {
				return r, fmt.Errorf("expression %d: meta load without cmp", i)
			}
			switch e.Key {
			case expr.MetaKeyIIFNAME:
				m.IIF = string(bytes.TrimRight(c.Data, "\x00"))
			case expr.MetaKeyNFPROTO:
				if len(c.Data) != 1 {
					return r, fmt.Errorf("expression %d: bad nfproto cmp", i)
				}
				switch c.Data[0] {
				case unix.NFPROTO_IPV4:
					m.NFProto = ir.IPv4
				case unix.NFPROTO_IPV6:
					m.NFProto = ir.IPv6
				default:
					return r, fmt.Errorf("expression %d: unknown nfproto %d", i, c.Data[0])
				}
			case expr.MetaKeyL4PROTO:
				if len(c.Data) != 1 {
					return r, fmt.Errorf("expression %d: bad l4proto cmp", i)
				}
				l4num, l4known = c.Data[0], true
				for name, v := range l4ProtoNum {
					if v == l4num {
						m.L4Proto = name
					}
				}
				if m.L4Proto == "" {
					return r, fmt.Errorf("expression %d: unknown l4proto %d", i, l4num)
				}
			default:
				return r, fmt.Errorf("expression %d: unsupported meta key %d", i, e.Key)
			}
			i += 2
		case *expr.Fib:
			c, ok := cmpAt(i+1, expr.CmpOpEq)
			if !ok || !e.FlagDADDR || !e.ResultADDRTYPE || len(c.Data) != 4 ||
				binaryutil.NativeEndian.Uint32(c.Data) != unix.RTN_LOCAL {
				return r, fmt.Errorf("expression %d: unsupported fib match", i)
			}
			m.FibDaddrLocal = true
			i += 2
		case *expr.Ct:
			switch e.Key {
			case expr.CtKeyDIRECTION:
				c, ok := cmpAt(i+1, expr.CmpOpEq)
				if !ok || len(c.Data) != 1 || c.Data[0] != 0 {
					return r, fmt.Errorf("expression %d: unsupported ct direction match", i)
				}
				m.CtDirectionOriginal = true
				i += 2
			case expr.CtKeySTATE:
				bw, ok := at(i + 1).(*expr.Bitwise)
				_, ok2 := cmpAt(i+2, expr.CmpOpNeq)
				if !ok || !ok2 || len(bw.Mask) != 4 {
					return r, fmt.Errorf("expression %d: unsupported ct state match", i)
				}
				mask := binaryutil.NativeEndian.Uint32(bw.Mask)
				for _, s := range ctStateBits {
					if mask&s.bit != 0 {
						m.CtStates = append(m.CtStates, s.name)
					}
				}
				i += 3
			default:
				return r, fmt.Errorf("expression %d: unsupported ct key %d", i, e.Key)
			}
		case *expr.Payload:
			var err error
			i, err = decodePayload(exprs, i, m, l4known, anon)
			if err != nil {
				return r, err
			}
		case *expr.Counter:
			r.Counter = true
			i++
		case *expr.Limit:
			lg, ok := at(i + 1).(*expr.Log)
			if !ok || e.Type != expr.LimitTypePkts || e.Unit != expr.LimitTimeSecond || e.Over {
				return r, fmt.Errorf("expression %d: unsupported limit", i)
			}
			r.Log = &ir.Log{Group: lg.Group, Prefix: strings.TrimRight(string(lg.Data), "\x00"),
				Snaplen: lg.Snaplen, Rate: uint32(e.Rate), Burst: e.Burst}
			i += 2
		case *expr.Verdict:
			switch e.Kind {
			case expr.VerdictAccept:
				r.Verdict = ir.Accept
			case expr.VerdictDrop:
				r.Verdict = ir.Drop
			case expr.VerdictReturn:
				r.Verdict = ir.Return
			case expr.VerdictJump:
				r.Verdict, r.Target = ir.Jump, e.Chain
			default:
				return r, fmt.Errorf("expression %d: unsupported verdict %d", i, e.Kind)
			}
			i++
		default:
			return r, fmt.Errorf("expression %d: unsupported expression %T", i, e)
		}
	}
	normalizeMatch(m)
	return r, nil
}

// decodePayload decodes a payload load at exprs[i] and its consumer.
func decodePayload(exprs []expr.Any, i int, m *ir.Match, l4known bool, anon map[string]anonContents) (int, error) {
	p := exprs[i].(*expr.Payload)
	if i+1 >= len(exprs) {
		return i, fmt.Errorf("expression %d: payload load without consumer", i)
	}
	next := exprs[i+1]
	switch {
	case p.Base == expr.PayloadBaseNetworkHeader:
		lk, ok := next.(*expr.Lookup)
		if !ok || lk.Invert {
			return i, fmt.Errorf("expression %d: unsupported network header match", i)
		}
		switch {
		case p.Offset == 12 && p.Len == 4:
			m.NFProto = ir.IPv4
		case p.Offset == 8 && p.Len == 16:
			m.NFProto = ir.IPv6
		default:
			return i, fmt.Errorf("expression %d: unsupported network header field", i)
		}
		m.SrcSet = lk.SetName
		return i + 2, nil
	case p.Base == expr.PayloadBaseTransportHeader && l4known:
		icmp := m.L4Proto == ir.ICMP || m.L4Proto == ir.ICMPv6
		switch {
		case icmp && p.Offset == 0 && p.Len == 1:
			vals, err := consumerValues(next, 1, anon)
			if err != nil {
				return i, fmt.Errorf("expression %d: %w", i+1, err)
			}
			for _, v := range vals {
				name, ok := icmpTypeName(m.L4Proto, v.first[0])
				if !ok {
					return i, fmt.Errorf("expression %d: unknown %s type %d", i+1, m.L4Proto, v.first[0])
				}
				m.ICMPTypes = append(m.ICMPTypes, name)
			}
		case !icmp && p.Offset == 0 && p.Len == 4:
			c, ok := next.(*expr.Cmp)
			if !ok || c.Op != expr.CmpOpEq || len(c.Data) != 4 {
				return i, fmt.Errorf("expression %d: unsupported port pair match", i)
			}
			sp, dp := binary.BigEndian.Uint16(c.Data[:2]), binary.BigEndian.Uint16(c.Data[2:])
			m.SPorts = []ir.PortRange{{From: sp, To: sp}}
			m.DPorts = []ir.PortRange{{From: dp, To: dp}}
		case !icmp && (p.Offset == 0 || p.Offset == 2) && p.Len == 2:
			vals, err := consumerValues(next, 2, anon)
			if err != nil {
				return i, fmt.Errorf("expression %d: %w", i+1, err)
			}
			prs := make([]ir.PortRange, len(vals))
			for k, v := range vals {
				prs[k] = ir.PortRange{From: binary.BigEndian.Uint16(v.first), To: binary.BigEndian.Uint16(v.last)}
			}
			if p.Offset == 0 {
				m.SPorts = prs
			} else {
				m.DPorts = prs
			}
		default:
			return i, fmt.Errorf("expression %d: unsupported transport header field", i)
		}
		return i + 2, nil
	}
	return i, fmt.Errorf("expression %d: unsupported payload load", i)
}

// consumerValues decodes what register 1 is compared against: cmp eq (one
// value), range eq (one range) or a lookup in an anonymous set.
func consumerValues(e expr.Any, keyLen int, anon map[string]anonContents) ([]keyRange, error) {
	switch c := e.(type) {
	case *expr.Cmp:
		if c.Op != expr.CmpOpEq || len(c.Data) != keyLen {
			return nil, fmt.Errorf("unsupported cmp")
		}
		return []keyRange{{first: c.Data, last: c.Data}}, nil
	case *expr.Range:
		if c.Op != expr.CmpOpEq || len(c.FromData) != keyLen || len(c.ToData) != keyLen {
			return nil, fmt.Errorf("unsupported range")
		}
		return []keyRange{{first: c.FromData, last: c.ToData}}, nil
	case *expr.Lookup:
		a, ok := anon[c.SetName]
		if !ok || c.Invert {
			return nil, fmt.Errorf("lookup in unknown anonymous set %q", c.SetName)
		}
		if a.interval {
			return elementsToRanges(a.elems, keyLen)
		}
		out := make([]keyRange, 0, len(a.elems))
		for _, el := range a.elems {
			if len(el.Key) != keyLen {
				return nil, fmt.Errorf("set %q: key length %d, want %d", c.SetName, len(el.Key), keyLen)
			}
			out = append(out, keyRange{first: el.Key, last: el.Key})
		}
		slices.SortFunc(out, func(a, b keyRange) int { return bytes.Compare(a.first, b.first) })
		return out, nil
	}
	return nil, fmt.Errorf("unsupported %T", e)
}
