package nftables

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	nft "github.com/google/nftables"
)

// Interval sets (flags interval) are stored by the kernel's rbtree backend as
// boundary elements. nftables encodes the half-open interval [start, end) as
//
//	{Key: start}                      start element
//	{Key: end, IntervalEnd: true}     end element, end = last + 1
//
// with two conventions that this file mirrors exactly (verified against
// `nft --debug=netlink`, nftables 1.1.3):
//
//   - If the first interval does not start at the all-zero key, a leading
//     end element at the all-zero key is added.
//   - If an interval reaches the top of the key space (e.g.
//     255.255.255.255/32, 0.0.0.0/0, port 65535), last + 1 overflows and the
//     end element is omitted: an open start element extends to the maximum.

// keyRange is an inclusive range of big-endian keys of equal length.
type keyRange struct{ first, last []byte }

// increment returns k + 1 and false, or (nil, true) on overflow.
func increment(k []byte) ([]byte, bool) {
	out := slices.Clone(k)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			return out, false
		}
	}
	return nil, true
}

// decrement returns k - 1; k must not be all zero.
func decrement(k []byte) []byte {
	out := slices.Clone(k)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]--
		if out[i] != 0xff {
			break
		}
	}
	return out
}

func isZero(k []byte) bool {
	for _, b := range k {
		if b != 0 {
			return false
		}
	}
	return true
}

// rangesToElements encodes sorted, non-overlapping inclusive ranges as
// interval-set elements, following the nft conventions described above.
func rangesToElements(rs []keyRange) []nft.SetElement {
	if len(rs) == 0 {
		return nil
	}
	out := make([]nft.SetElement, 0, 2*len(rs)+1)
	if !isZero(rs[0].first) {
		out = append(out, nft.SetElement{Key: make([]byte, len(rs[0].first)), IntervalEnd: true})
	}
	for _, r := range rs {
		out = append(out, nft.SetElement{Key: slices.Clone(r.first)})
		if end, overflow := increment(r.last); !overflow {
			out = append(out, nft.SetElement{Key: end, IntervalEnd: true})
		}
	}
	return out
}

// elementsToRanges decodes interval-set elements (in any order, as dumped by
// the kernel) back into inclusive ranges, sorted ascending. keyLen is the
// key length in bytes.
func elementsToRanges(elems []nft.SetElement, keyLen int) ([]keyRange, error) {
	es := slices.Clone(elems)
	for _, e := range es {
		if len(e.Key) != keyLen {
			return nil, fmt.Errorf("set element key has %d bytes, want %d", len(e.Key), keyLen)
		}
	}
	// Ascending by key; at equal keys an end element (closing the previous
	// interval) sorts before a start element (opening the next one).
	slices.SortStableFunc(es, func(a, b nft.SetElement) int {
		if c := bytes.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		switch {
		case a.IntervalEnd && !b.IntervalEnd:
			return -1
		case !a.IntervalEnd && b.IntervalEnd:
			return 1
		}
		return 0
	})
	var out []keyRange
	var open []byte
	for _, e := range es {
		if e.IntervalEnd {
			if open == nil {
				// Leading all-zero end marker (or a stray end): nothing open.
				continue
			}
			if bytes.Equal(e.Key, open) {
				return nil, fmt.Errorf("empty interval at %x", e.Key)
			}
			out = append(out, keyRange{first: open, last: decrement(e.Key)})
			open = nil
			continue
		}
		if open != nil {
			return nil, fmt.Errorf("interval starting at %x has no end before %x", open, e.Key)
		}
		open = slices.Clone(e.Key)
	}
	if open != nil {
		// Open interval: extends to the top of the key space.
		top := bytes.Repeat([]byte{0xff}, keyLen)
		out = append(out, keyRange{first: open, last: top})
	}
	return out, nil
}

// prefixRange returns the inclusive key range of p (masked first).
func prefixRange(p netip.Prefix) keyRange {
	p = p.Masked()
	first := p.Addr().AsSlice()
	last := slices.Clone(first)
	hostBits := len(first)*8 - p.Bits()
	for i := len(last) - 1; i >= 0 && hostBits > 0; i-- {
		if hostBits >= 8 {
			last[i] = 0xff
			hostBits -= 8
			continue
		}
		last[i] |= byte(1<<hostBits) - 1
		hostBits = 0
	}
	return keyRange{first: first, last: last}
}

// prefixesToElements encodes prefixes (any order; they must not overlap) as
// interval-set elements for an address set.
func prefixesToElements(ps []netip.Prefix) []nft.SetElement {
	rs := make([]keyRange, len(ps))
	for i, p := range ps {
		rs[i] = prefixRange(p)
	}
	slices.SortFunc(rs, func(a, b keyRange) int { return bytes.Compare(a.first, b.first) })
	return rangesToElements(rs)
}

// rangeToPrefixes decomposes an inclusive address range into the minimal
// list of CIDR prefixes, ascending.
func rangeToPrefixes(r keyRange) ([]netip.Prefix, error) {
	addr, ok := netip.AddrFromSlice(r.first)
	if !ok {
		return nil, fmt.Errorf("invalid address key %x", r.first)
	}
	lastAddr, ok := netip.AddrFromSlice(r.last)
	if !ok {
		return nil, fmt.Errorf("invalid address key %x", r.last)
	}
	maxBits := addr.BitLen()
	var out []netip.Prefix
	for {
		// Largest aligned prefix at addr that does not pass lastAddr.
		bits := maxBits
		for b := 0; b <= maxBits; b++ {
			p := netip.PrefixFrom(addr, b)
			if p.Masked().Addr() != addr {
				continue
			}
			pr := prefixRange(p)
			if bytes.Compare(pr.last, r.last) <= 0 {
				bits = b
				break
			}
		}
		p := netip.PrefixFrom(addr, bits)
		out = append(out, p)
		pl := prefixRange(p).last
		if bytes.Equal(pl, lastAddr.AsSlice()) {
			return out, nil
		}
		next, overflow := increment(pl)
		if overflow {
			return out, nil
		}
		addr, _ = netip.AddrFromSlice(next)
	}
}

// elementsToPrefixes decodes an address interval set back into prefixes.
func elementsToPrefixes(elems []nft.SetElement, keyLen int) ([]netip.Prefix, error) {
	rs, err := elementsToRanges(elems, keyLen)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, r := range rs {
		ps, err := rangeToPrefixes(r)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	return out, nil
}

func portKey(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }
