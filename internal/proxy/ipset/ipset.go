// Package ipset holds immutable IPv4/IPv6 address sets with per-entry
// expiry, built from lists.List, for the built-in proxy's per-connection
// deny/allow decisions (design note builtin-proxy.md, sections 2.1 and 4.2).
//
// A Set stores, per family, sorted non-overlapping closed intervals of
// addresses (uint32 for IPv4, 128-bit for IPv6), each with an expiry. Lookup
// is a binary search without allocation.
//
// Expiry semantics match the nftables path (lists.List.Unexpired,
// ir.Unexpired): an entry expiring at T is in effect for instants strictly
// before T, and no longer matches at T or later. Where entries overlap (also
// across lists), an address matches until the latest expiry among the
// entries containing it, and a permanent entry beats any expiry, as in
// lists.NormalizeEntries.
package ipset

import (
	"cmp"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/shadowdao/nfsync/internal/lists"
)

// never is the expiry rank of a permanent interval.
const never = math.MaxUint32

// u128 is an IPv6 address as a 128-bit big-endian integer.
type u128 struct{ hi, lo uint64 }

func cmpU128(a, b u128) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}
	return cmp.Compare(a.lo, b.lo)
}

func incU128(a u128) u128 {
	a.lo++
	if a.lo == 0 {
		a.hi++
	}
	return a
}

func decU128(a u128) u128 {
	if a.lo == 0 {
		a.hi--
	}
	a.lo--
	return a
}

func incU32(a uint32) uint32 { return a + 1 }
func decU32(a uint32) uint32 { return a - 1 }

// family is one address family's intervals: [lo[i], hi[i]] sorted, disjoint
// and non-adjacent unless their expiries differ. exp[i] is an index into
// Set.times, or never; exp is nil when every interval is permanent.
type family[T any] struct {
	lo, hi []T
	exp    []uint32
}

func (f *family[T]) rank(i int) uint32 {
	if f.exp == nil {
		return never
	}
	return f.exp[i]
}

// Set is an immutable union of address prefixes with per-entry expiry. It is
// safe for concurrent use. A nil *Set is valid and empty.
type Set struct {
	v4 family[uint32]
	v6 family[u128]
	// times are the distinct expiries in use, sorted ascending (UTC).
	times []time.Time
}

// entry is one input prefix as a closed interval, with its expiry rank into
// the build's provisional time table (or never).
type entry[T any] struct {
	lo, hi T
	exp    uint32
}

// Build returns the union of ls. Each address matches until the latest
// expiry among the entries (of any list) containing it; an entry without an
// expiry (absent from List.Expires, or a zero time) never expires. Entries
// already expired are kept, and simply never match at a later now. Prefixes
// are canonicalized like lists.Normalize does: masked, IPv4-mapped IPv6
// prefixes of length >= 96 treated as IPv4, invalid ones ignored. Runs in
// O(n log n) for n input prefixes.
func Build(ls ...lists.List) *Set {
	n4, n6 := 0, 0
	var times []time.Time
	for _, l := range ls {
		n4 += len(l.V4)
		n6 += len(l.V6)
		for _, t := range l.Expires {
			if !t.IsZero() {
				times = append(times, t.UTC())
			}
		}
	}
	slices.SortFunc(times, time.Time.Compare)
	times = slices.CompactFunc(times, time.Time.Equal)
	rankOf := func(p netip.Prefix, exps map[netip.Prefix]time.Time) uint32 {
		t, ok := exps[p]
		if !ok || t.IsZero() {
			return never
		}
		i, _ := slices.BinarySearchFunc(times, t, time.Time.Compare)
		return uint32(i)
	}

	e4 := make([]entry[uint32], 0, n4)
	e6 := make([]entry[u128], 0, n6)
	for _, l := range ls {
		for _, fam := range [2][]netip.Prefix{l.V4, l.V6} {
			for _, p := range fam {
				q, ok := canon(p)
				if !ok {
					continue
				}
				r := rankOf(p, l.Expires)
				if q.Addr().Is4() {
					lo, hi := range4(q)
					e4 = append(e4, entry[uint32]{lo, hi, r})
				} else {
					lo, hi := range6(q)
					e6 = append(e6, entry[u128]{lo, hi, r})
				}
			}
		}
	}

	s := &Set{
		v4: sweep(e4, cmp.Compare[uint32], incU32, decU32),
		v6: sweep(e6, cmpU128, incU128, decU128),
	}
	s.compactTimes(times)
	return s
}

// compactTimes keeps only the expiries still referenced after the sweep and
// renumbers the ranks, so that every element of s.times changes some match
// result (NextExpiry) and equal sets have equal tables (Equal).
func (s *Set) compactTimes(times []time.Time) {
	used := make([]bool, len(times))
	for _, r := range s.v4.exp {
		if r != never {
			used[r] = true
		}
	}
	for _, r := range s.v6.exp {
		if r != never {
			used[r] = true
		}
	}
	remap := make([]uint32, len(times))
	var out []time.Time
	for i, u := range used {
		if u {
			remap[i] = uint32(len(out))
			out = append(out, times[i])
		}
	}
	for _, exp := range [2][]uint32{s.v4.exp, s.v6.exp} {
		for i, r := range exp {
			if r != never {
				exp[i] = remap[r]
			}
		}
	}
	s.times = out
}

// canon masks p and converts IPv4-mapped IPv6 prefixes of length >= 96 to
// IPv4, as lists.Normalize does. ok is false for invalid prefixes and for
// IPv4-mapped prefixes shorter than /96, which (as in lists) stay IPv6.
func canon(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	a := p.Addr().WithZone("")
	if a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	} else {
		p = netip.PrefixFrom(a, p.Bits())
	}
	return p.Masked(), true
}

func range4(p netip.Prefix) (lo, hi uint32) {
	b := p.Addr().As4()
	lo = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	host := 32 - p.Bits()
	if host == 32 {
		return 0, math.MaxUint32
	}
	return lo, lo | (1<<host - 1)
}

func to128(a netip.Addr) u128 {
	b := a.As16()
	var x u128
	for i := range 8 {
		x.hi = x.hi<<8 | uint64(b[i])
		x.lo = x.lo<<8 | uint64(b[8+i])
	}
	return x
}

func range6(p netip.Prefix) (lo, hi u128) {
	lo = to128(p.Addr())
	host := 128 - p.Bits()
	hi = lo
	switch {
	case host >= 64:
		hi.lo = math.MaxUint64
		if host == 128 {
			hi.hi = math.MaxUint64
		} else {
			hi.hi |= 1<<(host-64) - 1
		}
	case host > 0:
		hi.lo |= 1<<host - 1
	}
	return lo, hi
}

// sweep turns entries (CIDR intervals, so any two are nested or disjoint)
// into disjoint intervals carrying, for each address, the latest expiry of
// the entries containing it. Adjacent results with equal expiry are merged.
func sweep[T any](es []entry[T], cmpT func(a, b T) int, inc, dec func(T) T) family[T] {
	// Outer intervals first: by lo ascending, then hi descending.
	slices.SortFunc(es, func(a, b entry[T]) int {
		if c := cmpT(a.lo, b.lo); c != 0 {
			return c
		}
		return cmpT(b.hi, a.hi)
	})
	var f family[T]
	allNever := true
	emit := func(lo, hi T, r uint32) {
		if r != never {
			allNever = false
		}
		if k := len(f.lo) - 1; k >= 0 && f.exp[k] == r && cmpT(inc(f.hi[k]), lo) == 0 {
			f.hi[k] = hi
			return
		}
		f.lo = append(f.lo, lo)
		f.hi = append(f.hi, hi)
		f.exp = append(f.exp, r)
	}
	// stack holds the open (enclosing) intervals with their effective rank:
	// the max over themselves and their ancestors (never is the max).
	type open struct {
		hi T
		r  uint32
	}
	var stack []open
	var pos T // first address not yet emitted inside the open intervals
	done := false
	// closeTop emits the rest of the innermost open interval and pops it.
	closeTop := func() {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !done && cmpT(pos, top.hi) <= 0 {
			emit(pos, top.hi, top.r)
			var zero T
			pos = inc(top.hi)
			if cmpT(pos, zero) == 0 { // wrapped past the last address
				done = true
			}
		}
	}
	for _, e := range es {
		for len(stack) > 0 && cmpT(stack[len(stack)-1].hi, e.lo) < 0 {
			closeTop()
		}
		r := e.exp
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			if !done && cmpT(pos, e.lo) < 0 {
				emit(pos, dec(e.lo), top.r)
			}
			r = max(r, top.r)
		}
		// e.lo >= pos always holds here; done cannot be set with e pending,
		// since only an interval ending at the last address sets it and
		// nothing starts after that.
		pos = e.lo
		done = false
		stack = append(stack, open{e.hi, r})
	}
	for len(stack) > 0 {
		closeTop()
	}
	if allNever {
		f.exp = nil
	}
	f.lo = slices.Clip(f.lo)
	f.hi = slices.Clip(f.hi)
	f.exp = slices.Clip(f.exp)
	return f
}

// Contains reports whether a is in s at instant now: some entry contains a
// and is permanent or expires strictly after now. IPv4-mapped IPv6
// addresses match IPv4 entries; the zone is ignored. The zero Addr and a
// nil Set never match. O(log n), no allocation.
func (s *Set) Contains(a netip.Addr, now time.Time) bool {
	if s == nil {
		return false
	}
	a = a.Unmap()
	switch {
	case a.Is4():
		b := a.As4()
		x := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		f := &s.v4
		// first i with hi[i] >= x
		i, j := 0, len(f.hi)
		for i < j {
			h := int(uint(i+j) >> 1)
			if f.hi[h] < x {
				i = h + 1
			} else {
				j = h
			}
		}
		if i == len(f.hi) || f.lo[i] > x {
			return false
		}
		return s.live(f.rank(i), now)
	case a.Is6():
		x := to128(a)
		f := &s.v6
		i, j := 0, len(f.hi)
		for i < j {
			h := int(uint(i+j) >> 1)
			if cmpU128(f.hi[h], x) < 0 {
				i = h + 1
			} else {
				j = h
			}
		}
		if i == len(f.hi) || cmpU128(f.lo[i], x) > 0 {
			return false
		}
		return s.live(f.rank(i), now)
	}
	return false
}

func (s *Set) live(r uint32, now time.Time) bool {
	return r == never || now.Before(s.times[r])
}

// NextExpiry returns the earliest instant strictly after now at which some
// Contains result changes because an interval expires (results change only
// through expiry, and only from true to false). ok is false when nothing in
// s expires after now. Results are constant on [now, t).
func (s *Set) NextExpiry(now time.Time) (t time.Time, ok bool) {
	if s == nil {
		return time.Time{}, false
	}
	i, found := slices.BinarySearchFunc(s.times, now, time.Time.Compare)
	if found {
		i++
	}
	if i == len(s.times) {
		return time.Time{}, false
	}
	return s.times[i], true
}

// Len is the number of intervals (both families), including expired ones.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.v4.lo) + len(s.v6.lo)
}

// LenV4 and LenV6 are the number of intervals per family.
func (s *Set) LenV4() int {
	if s == nil {
		return 0
	}
	return len(s.v4.lo)
}

// LenV6: see LenV4.
func (s *Set) LenV6() int {
	if s == nil {
		return 0
	}
	return len(s.v6.lo)
}

// Equal reports whether s and o match the same addresses at every instant.
// The representation is canonical, so this is a plain comparison. The proxy
// can use it to skip revocation when a listener's sets did not change. nil
// equals an empty set.
func (s *Set) Equal(o *Set) bool {
	if s.Len() == 0 || o.Len() == 0 {
		return s.Len() == o.Len()
	}
	return equalFamily(s.v4, o.v4) && equalFamily(s.v6, o.v6) &&
		slices.EqualFunc(s.times, o.times, time.Time.Equal)
}

func equalFamily[T comparable](a, b family[T]) bool {
	return slices.Equal(a.lo, b.lo) && slices.Equal(a.hi, b.hi) && slices.Equal(a.exp, b.exp)
}

// Compact returns a set without the intervals expired at now (and itself
// when none has), so a long-running proxy can drop dead entries at the
// NextExpiry timer. Contains results at instants >= now are unchanged.
func (s *Set) Compact(now time.Time) *Set {
	if s == nil {
		return nil
	}
	// Ranks below cut have expired: their time is at or before now.
	cut, found := slices.BinarySearchFunc(s.times, now, time.Time.Compare)
	if found {
		cut++
	}
	if cut == 0 {
		return s
	}
	out := &Set{
		v4:    compactFamily(s.v4, uint32(cut)),
		v6:    compactFamily(s.v6, uint32(cut)),
		times: slices.Clip(slices.Clone(s.times[cut:])),
	}
	return out
}

func compactFamily[T any](f family[T], cut uint32) family[T] {
	if f.exp == nil {
		return f
	}
	var g family[T]
	allNever := true
	for i, r := range f.exp {
		if r == never {
			g.exp = append(g.exp, r)
		} else if r >= cut {
			g.exp = append(g.exp, r-cut)
			allNever = false
		} else {
			continue
		}
		g.lo = append(g.lo, f.lo[i])
		g.hi = append(g.hi, f.hi[i])
	}
	if allNever {
		g.exp = nil
	}
	return g
}
