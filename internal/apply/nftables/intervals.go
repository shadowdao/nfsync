package nftables

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"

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
//
// timeout is the per-element timeout of the range's start element (0 =
// none): rangesToElements writes it, elementsToRanges reads it back together
// with expires, the time the kernel says is left. Like nft, only the start
// element of an interval carries the timeout; the kernel's garbage
// collector removes the matching end element with it.
type keyRange struct {
	first, last      []byte
	timeout, expires time.Duration
}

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
		out = append(out, nft.SetElement{Key: slices.Clone(r.first), Timeout: r.timeout})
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
	d, err := decodeIntervals(elems, keyLen)
	return d.ranges, err
}

// decodedIntervals is an interval set as the kernel holds it.
type decodedIntervals struct {
	// ranges are the intervals, sorted ascending, including any whose
	// timeout ran out (expires <= 0) that the kernel still lists.
	ranges []keyRange
	// zeroEnd: the set holds nft's leading end element at the all-zero key.
	zeroEnd bool
	// strayEnds counts end elements at a non-zero key that close nothing.
	// The kernel leaves one behind for an interval whose start element
	// timed out but has not been garbage-collected yet (dumps skip expired
	// elements, and only start elements carry a timeout).
	strayEnds int
}

// decodeIntervals is elementsToRanges with what it skips: the leading
// zero end element and stray end elements.
func decodeIntervals(elems []nft.SetElement, keyLen int) (decodedIntervals, error) {
	var d decodedIntervals
	es := slices.Clone(elems)
	for _, e := range es {
		if len(e.Key) != keyLen {
			return d, fmt.Errorf("set element key has %d bytes, want %d", len(e.Key), keyLen)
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
	var open []byte
	var openTimeout, openExpires time.Duration
	for _, e := range es {
		if e.IntervalEnd {
			if open == nil {
				// Leading all-zero end marker, or a stray end: nothing open.
				if isZero(e.Key) {
					d.zeroEnd = true
				} else {
					d.strayEnds++
				}
				continue
			}
			if bytes.Equal(e.Key, open) {
				return d, fmt.Errorf("empty interval at %x", e.Key)
			}
			d.ranges = append(d.ranges, keyRange{first: open, last: decrement(e.Key), timeout: openTimeout, expires: openExpires})
			open = nil
			continue
		}
		if open != nil {
			return d, fmt.Errorf("interval starting at %x has no end before %x", open, e.Key)
		}
		open = slices.Clone(e.Key)
		openTimeout, openExpires = e.Timeout, e.Expires
	}
	if open != nil {
		// Open interval: extends to the top of the key space.
		top := bytes.Repeat([]byte{0xff}, keyLen)
		d.ranges = append(d.ranges, keyRange{first: open, last: top, timeout: openTimeout, expires: openExpires})
	}
	return d, nil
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
// interval-set elements for an address set. Prefixes with an entry in
// expires get a per-element timeout of expires - now, rounded up to the
// kernel's millisecond resolution (at least 1ms: a zero timeout would make
// the element permanent). Callers drop expired prefixes first
// (ir.Unexpired).
func prefixesToElements(ps []netip.Prefix, expires map[netip.Prefix]time.Time, now time.Time) []nft.SetElement {
	return rangesToElements(prefixesToRanges(ps, expires, now))
}

// prefixesToRanges returns one range per prefix (the encoding never merges
// adjacent prefixes: each keeps its own timeout), sorted ascending, with
// timeouts as described at prefixesToElements.
func prefixesToRanges(ps []netip.Prefix, expires map[netip.Prefix]time.Time, now time.Time) []keyRange {
	rs := make([]keyRange, len(ps))
	for i, p := range ps {
		rs[i] = prefixRange(p)
		if t, ok := expires[p]; ok {
			rs[i].timeout = elementTimeout(t.Sub(now))
		}
	}
	slices.SortFunc(rs, func(a, b keyRange) int { return bytes.Compare(a.first, b.first) })
	return rs
}

// elementTimeout rounds a remaining lifetime up to whole milliseconds, at
// least 1ms.
func elementTimeout(d time.Duration) time.Duration {
	ms := (d + time.Millisecond - 1) / time.Millisecond
	return max(ms, 1) * time.Millisecond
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
// For intervals with a per-element timeout, remaining holds the time the
// kernel reported as left (nil if no element has a timeout). Intervals whose
// timeout has run out but that the kernel's garbage collector has not
// removed yet (timeout set, nothing left) are skipped: they no longer match
// on current kernels and are gone within a GC interval on older ones.
func elementsToPrefixes(elems []nft.SetElement, keyLen int) (ps []netip.Prefix, remaining map[netip.Prefix]time.Duration, err error) {
	ps, remaining, _, err = decodeAddrSet(elems, keyLen)
	return ps, remaining, err
}

// kernelSet is an address set's contents exactly as the kernel holds them,
// for planning element deltas against (see delta.go).
type kernelSet struct {
	// ranges are the live intervals (expired ones left out), sorted.
	ranges []keyRange
	// zeroEnd: nft's leading end element at the all-zero key is present.
	zeroEnd bool
	// garbage: the set still holds timed-out elements the kernel's garbage
	// collector has not removed (an expired interval, or the end element it
	// leaves behind). Deltas are not planned against such a set.
	garbage bool
}

// decodeAddrSet is elementsToPrefixes that also returns the set's intervals
// as the kernel holds them.
func decodeAddrSet(elems []nft.SetElement, keyLen int) (ps []netip.Prefix, remaining map[netip.Prefix]time.Duration, ks *kernelSet, err error) {
	d, err := decodeIntervals(elems, keyLen)
	if err != nil {
		return nil, nil, nil, err
	}
	ks = &kernelSet{zeroEnd: d.zeroEnd, garbage: d.strayEnds > 0}
	for _, r := range d.ranges {
		if r.timeout != 0 && r.expires <= 0 {
			ks.garbage = true
			continue
		}
		ks.ranges = append(ks.ranges, r)
		rps, err := rangeToPrefixes(r)
		if err != nil {
			return nil, nil, nil, err
		}
		ps = append(ps, rps...)
		if r.timeout != 0 {
			if remaining == nil {
				remaining = map[netip.Prefix]time.Duration{}
			}
			for _, p := range rps {
				remaining[p] = r.expires
			}
		}
	}
	return ps, remaining, ks, nil
}

func portKey(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }
