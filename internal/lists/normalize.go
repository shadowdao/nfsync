package lists

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
)

// Normalize returns the canonical List for prefixes: split into IPv4 and
// IPv6, host bits masked, IPv4-mapped IPv6 prefixes (length >= 96) converted
// to IPv4, sorted, deduplicated, prefixes contained in others removed, and
// sibling prefixes merged repeatedly (10.0.0.0/25 + 10.0.0.128/25 becomes
// 10.0.0.0/24, and so on up the tree). The result covers exactly the same
// addresses as the input, with the minimal number of prefixes.
//
// Invalid (zero) prefixes are ignored. The input slice is not modified.
// Runs in O(n log n).
func Normalize(prefixes []netip.Prefix) List {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return List{V4: normalizeFamily(v4), V6: normalizeFamily(v6)}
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
// List), every line terminated by '\n', no comments. Single hosts are always
// written in CIDR form (/32, /128) so every line has the same shape. The
// output re-parses with Parse to the same List (for a normalized List), and
// it is byte-for-byte deterministic, so it is what `build` hashes and
// publishes. An empty List formats to an empty slice.
func Format(l List) []byte {
	var b bytes.Buffer
	b.Grow(l.Len() * 20)
	for _, p := range l.V4 {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	for _, p := range l.V6 {
		b.WriteString(p.String())
		b.WriteByte('\n')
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
