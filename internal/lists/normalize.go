package lists

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"time"
)

// Normalize returns the canonical List for prefixes, all of them permanent:
// split into IPv4 and IPv6, host bits masked, IPv4-mapped IPv6 prefixes
// (length >= 96) converted to IPv4, sorted, deduplicated, prefixes contained
// in others removed, and sibling prefixes merged repeatedly (10.0.0.0/25 +
// 10.0.0.128/25 becomes 10.0.0.0/24, and so on up the tree). The result
// covers exactly the same addresses as the input, with the minimal number of
// prefixes, and its Expires is nil. It equals NormalizeEntries with every
// entry permanent.
//
// Invalid (zero) prefixes are ignored. The input slice is not modified.
// Runs in O(n log n).
func Normalize(prefixes []netip.Prefix) List {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		p, ok := canonPrefix(p)
		if !ok {
			continue
		}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return List{V4: normalizeFamily(v4), V6: normalizeFamily(v6)}
}

// NormalizeEntries returns the canonical List for entries that may carry an
// expiry. Prefixes are canonicalized as in Normalize (masked, IPv4-mapped
// converted, invalid ones ignored) and expiries converted to UTC.
//
// The result covers, at every instant t, exactly the addresses covered by
// some input entry that is permanent or expires after t. Within a family its
// prefixes are sorted by (address, length) and never overlap (the sets they
// feed have no auto-merge), so every address has exactly one expiry: the
// latest of the entries containing it (permanent beats any expiry). Hence:
//
//   - Duplicate prefixes keep the latest expiry; permanent wins.
//   - An entry contained in a prefix that lives at least as long is dropped.
//   - An expiring prefix that contains a longer-lived entry is split: the
//     longer-lived part keeps its own prefix and expiry, and the rest of the
//     container becomes the minimal set of CIDR pieces carrying the
//     container's expiry (10.0.0.0/24 expiring at X plus permanent
//     10.0.0.0/26 gives 10.0.0.0/26 permanent, 10.0.0.64/26 and
//     10.0.0.128/25 expiring at X).
//   - Sibling prefixes are merged only when they have the same expiry (or are
//     both permanent).
//
// Without any expiries the result is identical to Normalize. The input slice
// is not modified. Runs in O(n log n) (times the address length for splits).
func NormalizeEntries(es []Entry) List {
	var v4, v6 []Entry
	expiring := false
	for _, e := range es {
		p, ok := canonPrefix(e.Prefix)
		if !ok {
			continue
		}
		e.Prefix = p
		if !e.Expires.IsZero() {
			e.Expires = e.Expires.UTC()
			expiring = true
		}
		if p.Addr().Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	if !expiring {
		return List{V4: normalizeFamily(entryPrefixes(v4)), V6: normalizeFamily(entryPrefixes(v6))}
	}
	var l List
	l.Expires = make(map[netip.Prefix]time.Time)
	l.V4 = normalizeFamilyEntries(v4, l.Expires)
	l.V6 = normalizeFamilyEntries(v6, l.Expires)
	if len(l.Expires) == 0 {
		l.Expires = nil
	}
	return l
}

// canonPrefix masks p and converts IPv4-mapped prefixes to IPv4. It reports
// false for an invalid prefix.
func canonPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return p, false
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func entryPrefixes(es []Entry) []netip.Prefix {
	if len(es) == 0 {
		return nil
	}
	out := make([]netip.Prefix, len(es))
	for i, e := range es {
		out[i] = e.Prefix
	}
	return out
}

// cmpLife orders expiries by how long they last: a zero time (permanent)
// outlasts every expiry.
func cmpLife(a, b time.Time) int {
	switch az, bz := a.IsZero(), b.IsZero(); {
	case az && bz:
		return 0
	case az:
		return 1
	case bz:
		return -1
	}
	return a.Compare(b)
}

// normalizeFamilyEntries normalizes canonical entries of one family (some
// expiring), records non-zero expiries of the output in exps, and returns
// the sorted, non-overlapping prefixes.
//
// Prefixes form a laminar family, so the entries form a forest under
// containment. Walking it in sorted order (longest-lived duplicate first)
// with a stack of open ancestors, an entry matters only if it outlives its
// nearest kept ancestor; otherwise every address in it already lives at
// least as long, and it is dropped. Each kept entry owns a region: its prefix
// minus the kept entries directly below it (its "holes", which are disjoint
// and sorted). Every address belongs to exactly one region, whose expiry is
// the address's effective expiry. Regions are cut into CIDR pieces, then the
// pieces of each expiry are merged as in normalizeFamily.
func normalizeFamilyEntries(es []Entry, exps map[netip.Prefix]time.Time) []netip.Prefix {
	if len(es) == 0 {
		return nil
	}
	slices.SortFunc(es, func(a, b Entry) int {
		if c := comparePrefix(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return -cmpLife(a.Expires, b.Expires)
	})

	type region struct {
		p     netip.Prefix
		exp   time.Time
		holes []netip.Prefix
	}
	var regions []region
	type open struct {
		p   netip.Prefix
		exp time.Time
		reg int
	}
	var stack []open
	for _, e := range es {
		for n := len(stack); n > 0; n = len(stack) {
			if top := stack[n-1].p; top.Bits() <= e.Prefix.Bits() && top.Contains(e.Prefix.Addr()) {
				break
			}
			stack = stack[:n-1]
		}
		if n := len(stack); n > 0 {
			top := stack[n-1]
			if cmpLife(e.Expires, top.exp) <= 0 {
				continue // covered at least as long (includes duplicates)
			}
			regions[top.reg].holes = append(regions[top.reg].holes, e.Prefix)
		}
		regions = append(regions, region{p: e.Prefix, exp: e.Expires})
		stack = append(stack, open{p: e.Prefix, exp: e.Expires, reg: len(regions) - 1})
	}

	pieces := make([]Entry, 0, len(regions))
	for _, r := range regions {
		if len(r.holes) == 0 {
			pieces = append(pieces, Entry{Prefix: r.p, Expires: r.exp})
			continue
		}
		pieces = carve(r.p, r.holes, r.exp, pieces)
	}

	// Pieces of equal expiry are disjoint; merge siblings among them.
	slices.SortFunc(pieces, func(a, b Entry) int {
		if c := cmpLife(a.Expires, b.Expires); c != 0 {
			return c
		}
		return comparePrefix(a.Prefix, b.Prefix)
	})
	out := make([]netip.Prefix, 0, len(pieces))
	group := make([]netip.Prefix, 0, len(pieces))
	for i := 0; i < len(pieces); {
		j := i
		group = group[:0]
		for ; j < len(pieces) && cmpLife(pieces[j].Expires, pieces[i].Expires) == 0; j++ {
			group = append(group, pieces[j].Prefix)
		}
		merged := normalizeFamily(group)
		if exp := pieces[i].Expires; !exp.IsZero() {
			for _, p := range merged {
				exps[p] = exp
			}
		}
		out = append(out, merged...)
		i = j
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Clip(out)
}

// carve appends to out the minimal CIDR decomposition of p minus holes
// (sorted, disjoint, each strictly inside p), each piece carrying exp.
func carve(p netip.Prefix, holes []netip.Prefix, exp time.Time, out []Entry) []Entry {
	if len(holes) == 0 {
		return append(out, Entry{Prefix: p, Expires: exp})
	}
	if holes[0] == p {
		return out
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	hiAddr := setBit(p.Addr(), p.Bits())
	hi := netip.PrefixFrom(hiAddr, p.Bits()+1)
	k, _ := slices.BinarySearchFunc(holes, hiAddr, func(h netip.Prefix, a netip.Addr) int {
		return h.Addr().Compare(a)
	})
	out = carve(lo, holes[:k], exp, out)
	return carve(hi, holes[k:], exp, out)
}

// setBit returns a with bit i (0 = most significant) set.
func setBit(a netip.Addr, i int) netip.Addr {
	if a.Is4() {
		b := a.As4()
		b[i/8] |= 0x80 >> (i % 8)
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	b[i/8] |= 0x80 >> (i % 8)
	return netip.AddrFrom16(b)
}

// comparePrefix orders by address, then by prefix length (shorter first),
// so a covering prefix sorts before everything it contains.
func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// normalizeFamily normalizes masked prefixes of a single family in place.
func normalizeFamily(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	slices.SortFunc(ps, comparePrefix)

	// Prefixes form a laminar family (any two are nested or disjoint). In
	// this order, a prefix contained in an earlier one is contained in the
	// most recently kept one, so one comparison suffices. Duplicates are a
	// special case of containment.
	out := ps[:0]
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		// Merge with the previous prefix while they are siblings. out is
		// used as a stack; merging can cascade (/26+/26 -> /25, then that
		// /25 + the preceding /25 -> /24).
		for {
			n := len(out)
			if n == 0 {
				break
			}
			parent, ok := siblingParent(out[n-1], p)
			if !ok {
				break
			}
			out = out[:n-1]
			p = parent
		}
		out = append(out, p)
	}
	return slices.Clip(out)
}

// siblingParent reports whether lo and hi are the two halves of the same
// parent prefix (lo the lower half) and returns that parent.
func siblingParent(lo, hi netip.Prefix) (netip.Prefix, bool) {
	bits := lo.Bits()
	if bits == 0 || hi.Bits() != bits || lo.Addr() == hi.Addr() {
		return netip.Prefix{}, false
	}
	parent := netip.PrefixFrom(lo.Addr(), bits-1).Masked()
	if parent.Addr() != lo.Addr() || !parent.Contains(hi.Addr()) {
		return netip.Prefix{}, false
	}
	return parent, true
}

// Format returns the canonical text form of l: one prefix per line, IPv4
// first, then IPv6, each in the order stored in l (sorted, for a normalized
// List), every line terminated by '\n'. Single hosts are always written in
// CIDR form (/32, /128) so every line has the same shape. A prefix with an
// expiry in l.Expires is written as "<prefix> # expires=<time>", the time in
// UTC in time.RFC3339Nano form (2026-12-09T00:00:00Z); other lines carry no
// comment, so a List without expiries formats exactly as before expiries
// existed. The output re-parses with Parse to the same List, Expires
// included (for a normalized List), and it is byte-for-byte deterministic,
// so it is what `build` hashes and publishes. An empty List formats to an
// empty slice.
func Format(l List) []byte {
	var b bytes.Buffer
	b.Grow(l.Len()*20 + len(l.Expires)*32)
	for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
		for _, p := range fam {
			b.WriteString(p.String())
			if len(l.Expires) > 0 {
				if exp, ok := l.Expires[p]; ok && !exp.IsZero() {
					b.WriteString(" # expires=")
					b.WriteString(exp.UTC().Format(time.RFC3339Nano))
				}
			}
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// SHA256Hex returns the lowercase hex sha256 of data, the form used in
// manifest list references and cache file names.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ContainsDefaultRoute reports whether l contains 0.0.0.0/0 or ::/0 (any
// zero-length prefix). Validation uses it to flag lists that match
// everything.
func ContainsDefaultRoute(l List) bool {
	for _, p := range l.V4 {
		if p.Bits() == 0 {
			return true
		}
	}
	for _, p := range l.V6 {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// Diff returns the prefixes in new but not in old (added) and in old but not
// in new (removed), compared as exact prefixes per family. Inputs are
// expected to be normalized; outputs keep the input order.
//
// Limitation: the diff is at prefix granularity, not address granularity.
// If 10.0.0.0/24 is replaced by 10.0.0.0/25 (or the /24 is split because
// part of it was removed), the result reports 10.0.0.0/24 as removed and
// 10.0.0.0/25 as added, even though only 10.0.0.128/25 actually changed.
// Revocation treats this conservatively (it may consider more addresses
// affected than strictly necessary), which is safe.
func Diff(old, new List) (added, removed List) {
	added.V4 = setMinus(new.V4, old.V4)
	added.V6 = setMinus(new.V6, old.V6)
	removed.V4 = setMinus(old.V4, new.V4)
	removed.V6 = setMinus(old.V6, new.V6)
	return added, removed
}

// setMinus returns the elements of a not present in b, in a's order.
func setMinus(a, b []netip.Prefix) []netip.Prefix {
	if len(a) == 0 {
		return nil
	}
	in := make(map[netip.Prefix]struct{}, len(b))
	for _, p := range b {
		in[p] = struct{}{}
	}
	var out []netip.Prefix
	for _, p := range a {
		if _, ok := in[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}
