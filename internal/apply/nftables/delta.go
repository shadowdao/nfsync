package nftables

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"time"

	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Element deltas (spec decisions D17, D19).
//
// A changed set that a rule references is only ever written as a delta:
// delete the intervals that disappear, then add the intervals that are new.
// An interval is identified by its exact bounds (its start element and,
// unless it reaches the top of the key space, its end element), as the
// kernel holds them; an interval whose bounds or expiry changed is deleted
// and added again. Intervals present in both the kernel and the desired set
// are not touched.
//
// A set referenced by a rule is never flushed and refilled (decision D6's
// original shape), whatever the size of the change: on kernels 5.14-6.12
// (D19), flushing an in-use interval set and refilling it in one
// transaction let ~4.5% of the packets of an address that every state
// denies through (TestDiagLeak shapes A and B), while deltas (shapes J, K)
// never did on any kernel measured. A delta of every interval of a 50k set
// costs about what a refill did (~60 ms vs ~80 ms on 7.3/amd64).
//
// The old intervals come from the plan's source: the remembered ruleset
// (memory planning, exact: compile writes one interval per prefix) or the
// elements read back from the kernel (kernel planning, exact as dumped,
// including intervals the kernel holds in a shape compile would not write,
// e.g. a merged range added by hand). Either way the set ends up holding
// exactly the elements compile emits for the desired prefixes, so the
// remembered state stays exact.
//
// A delta is not possible, and the set is rebuilt instead (setDelta.rebuild:
// a full replace builds it under a staging name in a transaction of its
// own, switches the rules to it and deletes the old set, see replace.go),
// when
//
//   - it has elements with timeouts that expired, or expire within
//     deltaExpiryGuard, or did so recently: the kernel may still hold an
//     expired element (removed by its garbage collector, not at the
//     deadline), which a delete would not find and an add of the same key
//     would be silently ignored for (or collide with), while a set created
//     afresh holds neither;
//   - the kernel read-back shows timed-out elements not collected yet;
//   - the kernel rejected the delta batch, e.g. ENOENT for an element
//     removed by hand behind the marker (applyElements then rebuilds every
//     changed set).
//
// The delta leaves the set's old contents active for the datapath until
// the transaction commits (nf_tables generation masks): deleted elements
// become inactive and added ones active in the next generation only.
// TestDiagLeak (shapes J and K) and TestDatapathNeverOpensDuringUpdates
// ("small deltas", "element updates") check this against packets.
//
// A delta whose deleted intervals overlap its added intervals in address
// space (spec decision D22) is not used either: the set is rebuilt. That is
// an expiry change (the same interval deleted and re-added with its new
// timeout), and any merge, split or reshape of a range (an address covered
// by an old interval and by a new one). On 6.1 and 6.8 TestDatapathNever-
// OpensDuringUpdates "small deltas", which does exactly that to the
// always-denied address C's interval, let 1 of ~26,000 packets from C
// through in some runs: a datapath lookup during the commit can apparently
// miss both the old and the new interval. Only addresses covered by both the
// old and the new contents can be harmed that way, so deltas that only add,
// only remove, or add and remove disjoint intervals (sharing at most a
// boundary key, as TestDiagLeak J does) are kept.

// Kernels before 5.0 (spec decision D21). On EL8's 4.18, element deltas
// next to a live address let 1-2 of ~25,000 packets of an always-denied
// address through in half the runs of TestDatapathNeverOpensDuringUpdates
// "small deltas" (consistent with a packet-path rbtree lookup that steps
// over elements of an uncommitted transaction, fixed upstream by
// "nft_set_rbtree: skip elements in transaction from packet path"), while
// the staged rebuild (TestDiagLeak G) never leaked. So below 5.0 a set a
// rule references is never written to at all: every set whose elements
// change is rebuilt staged, in the element path and in a full replace
// (Applier.deltaSafe). A set whose elements did not change is not touched,
// so a no-op stays a no-op.

// deltaPolicy reports whether element deltas may be written to sets in use
// on the kernel release rel (`uname -r`): 5.0 or later. A release that does
// not parse counts as older (the staged rebuild is safe everywhere).
func deltaPolicy(rel string) bool {
	var major, minor int
	if n, _ := fmt.Sscanf(rel, "%d.%d", &major, &minor); n < 1 {
		return false
	}
	return major >= 5
}

// kernelRelease returns the running kernel's release ("" if unknown). A
// variable so that the package's unit tests never depend on the host
// kernel (TestMain pins it).
var kernelRelease = func() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// noDeltaWhy is the reason a changed set is rebuilt on a kernel before 5.0.
func noDeltaWhy(rel string) string {
	return fmt.Sprintf("kernel %s < 5.0: element deltas not leak-safe, rebuilding", rel)
}

// deltaExpiryGuard: see the list above. The kernel collects expired
// elements of interval sets about once a second; the guard leaves a wide
// margin for a busy or slow host.
const deltaExpiryGuard = 10 * time.Second

// interval is one interval of an address set with its absolute expiry
// (zero: permanent). Keys are kept in arrays so that planning a delta for a
// large set does not allocate per interval.
type interval struct {
	first, last [16]byte
	n           int // key length: 4 or 16
	exp         time.Time
}

// cmpInterval orders intervals by start, then end.
func cmpInterval(a, b *interval) int {
	if c := bytes.Compare(a.first[:a.n], b.first[:b.n]); c != 0 {
		return c
	}
	return bytes.Compare(a.last[:a.n], b.last[:b.n])
}

// elems returns iv's kernel elements: the start element, with a timeout
// relative to now when iv expires and withTimeout is set, and the end
// element unless iv reaches the top of the key space.
func (iv *interval) elems(withTimeout bool, now time.Time) []nft.SetElement {
	start := nft.SetElement{Key: slices.Clone(iv.first[:iv.n])}
	if withTimeout && !iv.exp.IsZero() {
		start.Timeout = elementTimeout(iv.exp.Sub(now))
	}
	if end, overflow := increment(iv.last[:iv.n]); !overflow {
		return []nft.SetElement{start, {Key: end, IntervalEnd: true}}
	}
	return []nft.SetElement{start}
}

// prefixInterval returns the interval compile writes for p.
func prefixInterval(p netip.Prefix, exp time.Time) interval {
	iv := interval{exp: exp}
	a := p.Masked().Addr()
	if a.Is4() {
		b := a.As4()
		copy(iv.first[:], b[:])
		iv.n = 4
	} else {
		iv.first, iv.n = a.As16(), 16
	}
	iv.last = iv.first
	for k, host := iv.n-1, iv.n*8-p.Bits(); k >= 0 && host > 0; k-- {
		bits := min(host, 8)
		iv.last[k] |= byte(1<<bits - 1)
		host -= bits
	}
	return iv
}

// prefixIntervals returns the intervals compile writes for ps: one per
// prefix, sorted.
func prefixIntervals(ps []netip.Prefix, expires map[netip.Prefix]time.Time) []interval {
	out := make([]interval, len(ps))
	for i, p := range ps {
		var exp time.Time
		if len(expires) > 0 {
			exp = expires[p]
		}
		out[i] = prefixInterval(p, exp)
	}
	if !slices.IsSortedFunc(out, func(a, b interval) int { return cmpInterval(&a, &b) }) {
		slices.SortFunc(out, func(a, b interval) int { return cmpInterval(&a, &b) })
	}
	return out
}

// rangeInterval converts a decoded kernel range.
func rangeInterval(r keyRange) interval {
	var iv interval
	iv.n = copy(iv.first[:], r.first)
	copy(iv.last[:], r.last)
	return iv
}

// needsZeroEnd reports whether compile emits nft's leading end element at
// the all-zero key for these sorted intervals.
func needsZeroEnd(ivs []interval) bool { return len(ivs) > 0 && !isZero(ivs[0].first[:ivs[0].n]) }

// setDelta is how one changed set is written.
type setDelta struct {
	// rebuild: no delta is possible; the set must be rebuilt under a
	// staging name (replace.go). why says what ruled out a delta.
	rebuild bool
	why     string
	// del and add are the elements to delete and to add (deletes are sent
	// first); delN and addN count them in intervals.
	del, add   []nft.SetElement
	delN, addN int
}

// written is the number of intervals the set's update writes (see
// ApplyStats.ElementsWritten; a rebuild writes the set twice, counted once
// here).
func (d setDelta) written(s ir.Set) int {
	if d.rebuild {
		return len(s.Elements)
	}
	return d.delN + d.addN
}

// planSetDelta decides how a changed set is written: cur is the set as
// observed (Normalize form, from memory or the kernel read-back) and want
// the desired set (Normalize form, Expires set). Expiries within tolerance
// of each other count as equal; now is the time add timeouts are relative
// to (compile's).
func planSetDelta(cur, want ir.Set, info *kernelInfo, tolerance time.Duration, now time.Time) setDelta {
	if why := info.noDelta[cur.Name]; why != "" {
		return setDelta{rebuild: true, why: why}
	}
	if info.kernelSets == nil {
		return planPrefixDelta(cur, want, info.expires[cur.Name], tolerance, now)
	}
	old, oldZero, why := kernelIntervals(info.kernelSets[cur.Name], info.readAt)
	if why != "" {
		return setDelta{rebuild: true, why: why}
	}
	return planDelta(old, oldZero, want, tolerance, now)
}

// planPrefixDelta is planDelta for a set planned from memory, where the
// kernel holds exactly one interval per remembered prefix: it compares the
// sorted prefix lists directly and builds intervals only for the changes,
// which keeps a small change to a large set cheap.
func planPrefixDelta(cur, want ir.Set, curExp map[netip.Prefix]time.Time, tolerance time.Duration, now time.Time) setDelta {
	old, nw := cur.Elements, want.Elements
	var gone, adds []interval
	for i, j := 0, 0; i < len(old) || j < len(nw); {
		c := 0
		switch {
		case j == len(nw):
			c = -1
		case i == len(old):
			c = 1
		default:
			c = old[i].Addr().Compare(nw[j].Addr())
			if c == 0 {
				c = old[i].Bits() - nw[j].Bits()
			}
		}
		switch {
		case c < 0:
			gone = append(gone, prefixInterval(old[i], curExp[old[i]]))
			i++
		case c > 0:
			adds = append(adds, prefixInterval(nw[j], want.Expires[nw[j]]))
			j++
		default:
			if o, w := curExp[old[i]], want.Expires[nw[j]]; !expiryEqual(o, w, tolerance) {
				gone = append(gone, prefixInterval(old[i], o))
				adds = append(adds, prefixInterval(nw[j], w))
			}
			i++
			j++
		}
	}
	zeroStart := func(ps []netip.Prefix) bool { return len(ps) > 0 && !ps[0].Masked().Addr().IsUnspecified() }
	return encodeDelta(gone, adds, zeroStart(old), zeroStart(nw), want.Family, now)
}

// planDelta computes the delta from old (the set as the kernel holds it,
// sorted; oldZero: it holds the leading zero end element) to the desired
// set want. Expiries within tolerance of each other count as equal. now is
// the time add timeouts are relative to (compile's).
func planDelta(old []interval, oldZero bool, want ir.Set, tolerance time.Duration, now time.Time) setDelta {
	nw := prefixIntervals(want.Elements, want.Expires)
	// Merge the two sorted lists: an interval only in old is deleted, one
	// only in nw is added, one in both is deleted and added again if its
	// expiry changed.
	var gone, adds []interval
	for i, j := 0, 0; i < len(old) || j < len(nw); {
		c := 0
		switch {
		case j == len(nw):
			c = -1
		case i == len(old):
			c = 1
		default:
			c = cmpInterval(&old[i], &nw[j])
		}
		switch {
		case c < 0:
			gone = append(gone, old[i])
			i++
		case c > 0:
			adds = append(adds, nw[j])
			j++
		default:
			if !expiryEqual(old[i].exp, nw[j].exp, tolerance) {
				gone, adds = append(gone, old[i]), append(adds, nw[j])
			}
			i++
			j++
		}
	}
	return encodeDelta(gone, adds, oldZero, needsZeroEnd(nw), want.Family, now)
}

// encodeDelta turns the intervals to delete and to add into elements,
// whatever their number (D19: never flush and refill). oldZero / wantZero:
// the leading zero end element is in the kernel / wanted.
func encodeDelta(gone, adds []interval, oldZero, wantZero bool, fam ir.Family, now time.Time) setDelta {
	if i, j, ok := firstOverlap(gone, adds); ok {
		return setDelta{rebuild: true, why: fmt.Sprintf("delta deletes %s and adds %s, which overlap (D22)", gone[i], adds[j])}
	}
	d := setDelta{delN: len(gone), addN: len(adds)}
	zero := make([]byte, familyKeyLen(fam))
	if !oldZero && wantZero {
		d.add = append(d.add, nft.SetElement{Key: zero, IntervalEnd: true})
	}
	for i := range gone {
		d.del = append(d.del, gone[i].elems(false, now)...)
	}
	if oldZero && !wantZero {
		d.del = append(d.del, nft.SetElement{Key: zero, IntervalEnd: true})
	}
	for i := range adds {
		d.add = append(d.add, adds[i].elems(true, now)...)
	}
	return d
}

// firstOverlap returns the first pair of intervals of a and b (each sorted
// by start, without overlaps among themselves) that share an address.
// Intervals that only touch (one ends right before the other starts) do not
// overlap.
func firstOverlap(a, b []interval) (int, int, bool) {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		switch {
		case bytes.Compare(a[i].last[:a[i].n], b[j].first[:b[j].n]) < 0:
			i++
		case bytes.Compare(b[j].last[:b[j].n], a[i].first[:a[i].n]) < 0:
			j++
		default:
			return i, j, true
		}
	}
	return 0, 0, false
}

// String formats iv as an address range.
func (iv interval) String() string {
	first, _ := netip.AddrFromSlice(iv.first[:iv.n])
	last, _ := netip.AddrFromSlice(iv.last[:iv.n])
	if first == last {
		return first.String()
	}
	return first.String() + "-" + last.String()
}

// familyKeyLen is the key length of an address set of family f.
func familyKeyLen(f ir.Family) int {
	if f == ir.IPv6 {
		return 16
	}
	return 4
}

// expiryEqual compares two absolute expiries (zero: permanent).
func expiryEqual(a, b time.Time, tolerance time.Duration) bool {
	if a.IsZero() || b.IsZero() {
		return a.IsZero() == b.IsZero()
	}
	d := a.Sub(b)
	return d <= tolerance && d >= -tolerance
}

// kernelIntervals returns a set's intervals as read back from the kernel,
// with absolute expiries (readAt plus the time left), whether the leading
// zero end element is present, and a reason when no delta may be planned
// against them.
func kernelIntervals(ks *kernelSet, readAt time.Time) ([]interval, bool, string) {
	if ks == nil {
		return nil, false, "set not read back"
	}
	if ks.garbage {
		return nil, false, "the kernel still holds timed-out elements"
	}
	ivs := make([]interval, len(ks.ranges))
	for i, r := range ks.ranges {
		ivs[i] = rangeInterval(r)
		if r.timeout != 0 {
			if r.expires < deltaExpiryGuard {
				return nil, false, "an element expires within " + deltaExpiryGuard.String()
			}
			ivs[i].exp = readAt.Add(r.expires)
		}
	}
	return ivs, ks.zeroEnd, ""
}

// noDelta reports, for the view of m at now, the sets that must not be
// delta-updated because of element expiry (see the list at the top): they
// are rebuilt instead.
func (m *memState) noDelta(now time.Time) map[string]string {
	var out map[string]string
	mark := func(name, why string) {
		if out == nil {
			out = map[string]string{}
		}
		out[name] = why
	}
	for name, until := range m.garbage {
		if now.Before(until) {
			mark(name, "elements expired recently")
		}
	}
	for _, s := range m.rs.Sets {
		for _, exp := range s.Expires {
			if exp.Before(now.Add(deltaExpiryGuard)) {
				mark(s.Name, "an element expired or expires within "+deltaExpiryGuard.String())
				break
			}
		}
	}
	return out
}

// carryGarbage records, in m (the state just applied), until when each set
// may still hold expired elements the kernel has not collected: sets that
// were not created afresh by the apply (st.fresh: new sets and rebuilt
// ones) keep prev's record, and gain one for elements of prev that expired
// by now (prev is what the kernel held when the apply was planned from
// memory). Sets in suspect (the kernel read-back showed uncollected
// elements) are marked from now.
func (m *memState) carryGarbage(prev *memState, st ApplyStats, suspect []string, now time.Time) {
	flushed := map[string]bool{}
	for _, n := range st.fresh {
		flushed[n] = true
	}
	mark := func(name string, until time.Time) {
		if flushed[name] || !until.After(now) || !until.After(m.garbage[name]) {
			return
		}
		if m.garbage == nil {
			m.garbage = map[string]time.Time{}
		}
		m.garbage[name] = until
	}
	if prev != nil && st.Planned == PlannedMemory {
		for name, until := range prev.garbage {
			mark(name, until)
		}
		for _, s := range prev.rs.Sets {
			for _, exp := range s.Expires {
				if !exp.After(now) {
					mark(s.Name, exp.Add(deltaExpiryGuard))
				}
			}
		}
	}
	for _, name := range suspect {
		mark(name, now.Add(deltaExpiryGuard))
	}
}
