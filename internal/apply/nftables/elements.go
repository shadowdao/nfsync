package nftables

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	nft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Apply modes, as reported by LastApplyMode and ApplyStats.Mode.
const (
	// ModeFull: the whole table was replaced (delete + add in one batch).
	ModeFull = "full"
	// ModeElements: only set elements and the generation marker were
	// written, in one batch: per changed set the delta (delete the
	// intervals that disappear, add the new ones; see delta.go).
	ModeElements = "elements"
	// ModeNoop: the kernel already held exactly the ruleset; nothing was
	// written.
	ModeNoop = "noop"
)

// ApplyStats describes the last successful Apply.
type ApplyStats struct {
	// Mode is ModeFull, ModeElements or ModeNoop.
	Mode string
	// Reason says why a full replace was chosen, e.g. "table does not
	// exist", "structure differs: chain \"pol_web\" rule 2 differs" or
	// "set \"x\" rebuilt: ..." (a set that cannot be delta-updated, see
	// delta.go); "" for ModeElements and ModeNoop. Useful in logs.
	Reason string
	// SetsChanged is the number of named sets written: the sets whose
	// elements differed (ModeElements); the sets created, rebuilt or
	// delta-updated (ModeFull); 0 (ModeNoop).
	SetsChanged int
	// ChangedSets names those sets, in ruleset order.
	ChangedSets []string
	// ElementsWritten counts what was written to those sets, in intervals
	// (each interval is one or two kernel elements; compile writes one
	// interval per prefix): for a set updated by delta, the intervals
	// added plus the intervals deleted (as the kernel held them, normally
	// one per prefix; an interval whose bounds or expiry changed counts
	// twice); for a set created by a full replace, all its prefixes; for a
	// rebuilt set, twice that (staging name, then final name).
	ElementsWritten int
	// ElementsDeleted is the part of ElementsWritten that was deleted
	// explicitly (deltas).
	ElementsDeleted int
	// RebuiltSets names the existing sets a full replace rebuilt under a
	// staging name rather than updating them by delta (properties changed,
	// contents not known, or no delta possible; see delta.go and
	// replace.go), in ruleset order. Always nil for ModeElements: no set a
	// rule references is ever flushed and refilled (spec decision D19).
	RebuiltSets []string
	// Transactions is the number of kernel transactions the apply took: 1
	// for the element path; 1-4 for a full replace (see replace.go).
	Transactions int
	// Planned says what the path was chosen against: PlannedMemory (the
	// ruleset this Applier applied last; only the generation marker was
	// read), PlannedKernel (the table was read back), or "" (element sync
	// disabled). See planElements.
	Planned string
	// ReadDuration is the time spent reading kernel state to choose the
	// path: the marker only when planning from memory, the whole table
	// otherwise (0 when element sync is disabled).
	ReadDuration time.Duration
	// Duration is the time Apply took in total, including ReadDuration.
	Duration time.Duration

	// suspect: sets whose kernel read-back showed timed-out elements not
	// collected yet (for memState.carryGarbage).
	suspect []string
	// fresh: sets the apply created (new or rebuilt), so they hold no
	// uncollected expired elements (for memState.carryGarbage).
	fresh []string
}

// LastApplyMode returns the path the last successful Apply took: ModeFull,
// ModeElements or ModeNoop ("" before the first successful Apply).
func (a *Applier) LastApplyMode() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats.Mode
}

// LastApplyStats returns statistics of the last successful Apply (zero
// value before the first one).
func (a *Applier) LastApplyStats() ApplyStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.stats
	st.ChangedSets = slices.Clone(st.ChangedSets)
	st.RebuiltSets = slices.Clone(st.RebuiltSets)
	st.suspect, st.fresh = nil, nil
	return st
}

// elementRetries bounds how often the element path is re-planned when a
// transaction (by anyone) committed between reading the kernel state and
// sending the batch.
const elementRetries = 3

// expiryTolerance is how far apart a desired element expiry and the one
// read back from the kernel may be and still count as equal. The kernel
// reports the time left (milliseconds); turning that back into an absolute
// time adds the dump's latency and scheduling jitter, so an exact
// comparison would rewrite expiring elements on every apply. An expiry edit
// smaller than this is not written to the kernel (the marker still is, and
// the agent drops the element at its desired expiry).
const expiryTolerance = 2 * time.Second

// Planning sources, as reported by ApplyStats.Planned.
const (
	// PlannedMemory: the element update was planned against the ruleset
	// this Applier applied last, after checking only the marker.
	PlannedMemory = "memory"
	// PlannedKernel: the kernel's table was read back (Current) to plan.
	PlannedKernel = "kernel"
)

// elemPlan is the outcome of planElements.
type elemPlan struct {
	// full is non-empty when a full replace is needed; it says why.
	full string
	// noop: the kernel already holds rs including its marker.
	noop bool
	// changed are indexes (into rs.Sets / program.sets) of the sets whose
	// elements differ.
	changed []int
	// deltas[k] says how set changed[k] is written.
	deltas []setDelta
	// suspect: see ApplyStats.suspect.
	suspect []string
	// rulesetGen is the kernel ruleset generation the plan was made for.
	rulesetGen uint32
	// source is PlannedMemory or PlannedKernel.
	source string
	// obs is the table state the plan was made against, for a full
	// replace that follows (nil when the plan did not read it).
	obs *observed
}

// observed is the table state a plan was made against. A full replace uses
// it to update the sets it keeps by delta (replace.go).
type observed struct {
	cur  *ir.Ruleset // as readState returns it (nil: no table)
	info *kernelInfo
	// tolerance: see planAgainst.
	tolerance time.Duration
	// rulesetGen is the kernel ruleset generation cur was read at.
	rulesetGen uint32
}

// setUpdate returns how the existing set want.Name (want: Normalize form,
// Expires set) is brought to want: changed reports whether it differs; d
// is its delta, or d.rebuild says why it must be rebuilt. now is the time
// compile made element timeouts relative to.
func (o *observed) setUpdate(want ir.Set, now time.Time) (d setDelta, changed bool) {
	if o == nil || o.cur == nil {
		return setDelta{rebuild: true, why: "contents not known"}, true
	}
	k := slices.IndexFunc(o.cur.Sets, func(s ir.Set) bool { return s.Name == want.Name })
	if k < 0 {
		return setDelta{rebuild: true, why: "not in the table as read"}, true
	}
	cur := o.cur.Sets[k]
	if cur.Family != want.Family {
		return setDelta{rebuild: true, why: "family differs"}, true
	}
	if slices.Equal(cur.Elements, want.Elements) && expiriesEqual(o.info.expires[want.Name], want.Expires, o.tolerance) {
		return setDelta{}, false
	}
	return planSetDelta(cur, want, o.info, o.tolerance, now), true
}

// memState is what an Applier remembers about the ruleset it applied last:
// the generation marker it wrote and the ruleset itself, as readState would
// read it back right after the apply.
type memState struct {
	gen string
	// rs is Normalize(applied ruleset) with Set.Expires kept (Normalize
	// clears them).
	rs       *ir.Ruleset
	comments map[string]string
	// timeoutSets: sets created with the timeout flag. Taken from the
	// ruleset as applied: a set keeps the flag after its last expiring
	// element expired.
	timeoutSets map[string]bool
	// garbage: per set, until when the kernel may still hold elements that
	// expired without being flushed (see carryGarbage in delta.go).
	garbage map[string]time.Time
}

func newMemState(rs *ir.Ruleset, gen string) *memState {
	m := &memState{gen: gen, rs: Normalize(rs), comments: map[string]string{}, timeoutSets: map[string]bool{}}
	byName := make(map[string]int, len(m.rs.Sets)) // Normalize sorts sets by name
	for i, s := range m.rs.Sets {
		byName[s.Name] = i
	}
	for _, s := range rs.Sets {
		if s.Comment != "" {
			m.comments[s.Name] = s.Comment
		}
		if s.HasTimeouts() {
			m.timeoutSets[s.Name] = true
			m.rs.Sets[byName[s.Name]].Expires = maps.Clone(s.Expires)
		}
	}
	return m
}

// view returns the remembered table as of now, in the shape readState
// returns: elements that expired since the apply are gone (the kernel
// removed them on its own), and the expiries are exact.
func (m *memState) view(now time.Time) (*ir.Ruleset, *kernelInfo) {
	cur := ir.Unexpired(m.rs, now)
	info := &kernelInfo{metaChain: true, marker: m.gen, setComments: m.comments, timeoutSets: m.timeoutSets, noDelta: m.noDelta(now)}
	for _, s := range cur.Sets {
		if s.HasTimeouts() {
			if info.expires == nil {
				info.expires = map[string]map[netip.Prefix]time.Time{}
			}
			info.expires[s.Name] = s.Expires
		}
	}
	return cur, info
}

// planElements decides whether rs (which has no expired elements) can be
// applied as an element-only update, and which sets it must rewrite.
//
// # What it compares against
//
// Planning from memory (ApplyStats.Planned == PlannedMemory): if this
// Applier applied a ruleset successfully before, and the generation marker
// in the kernel (one cheap read, see Generation) still equals the one it
// wrote then, the plan is made against that remembered ruleset, without
// reading the table back. Reading a table with tens of thousands of
// elements back costs far more than the update itself. This is safe
// because:
//
//   - the marker is a content hash written in the same transaction as the
//     table contents, so a matching marker proves the table is the one this
//     process wrote (or byte-for-byte the same ruleset written by another
//     nfsync): a table that was deleted, flushed, replaced by `nft -f` or by
//     another writer of a different ruleset no longer carries it;
//   - edits inside the table that leave the marker alone (someone adding a
//     rule or an element by hand) are what the agent's periodic drift check
//     is for (decision D9: reconcile.CheckDrift reads Current and compares),
//     which calls ForgetState and re-applies, so the next plan reads the
//     kernel;
//   - the element batch writes each changed set as a delta against the
//     remembered contents (decisions D17, D19, delta.go): deleting an
//     element the kernel does not hold makes the kernel reject the whole
//     batch (ENOENT), which applyElements answers by rebuilding the changed
//     sets (a full replace, replace.go), so a changed set ends up exactly
//     as desired whatever it held; and the ruleset generation is re-checked
//     right before the batch is sent (sendElements), exactly as for a plan
//     made from the kernel.
//
// Elements that expired since the remembered apply are dropped from it
// before comparing (the kernel removed them by their per-element timeout).
//
// Planning from the kernel (PlannedKernel) otherwise: on the first apply in
// this process, after a failed apply or ForgetState, when the marker differs
// or cannot be read. The table is read with the same machinery as Current
// (dumps bracketed by ruleset generation reads, retried until consistent),
// plus set comments, set timeout flags, element timeouts and the marker.
//
// # The comparison
//
// The update is element-only when the structure is equal, where structure is
// everything except set elements (and their expiries) and the marker:
//
//   - Normalize(rs) and the observed IR are compared with set elements
//     stripped: table, sets (order, names, families, sizes), chains (order,
//     names, hooks, priorities, policies) and every rule as decoded;
//   - set comments (not part of Current) are compared separately, and so is
//     each set's timeout flag (a set gaining its first or losing its last
//     expiring element changes structure);
//   - the read-back must contain nothing the IR cannot express: no rule
//     that does not decode (UnrecognizedVerdict), no set with flags or key
//     types compile does not create (map, default timeout, constant, ...),
//     no base chain of another type, and a regular marker chain must exist
//     (the batch flushes and refills it).
//
// A set is rewritten when its prefixes differ or an element's expiry
// differs (exactly, from memory; by more than expiryTolerance, from the
// kernel, which only reports the time left). A set that cannot be written
// as a delta (delta.go) makes applyElements fall back to a full replace
// that rebuilds it.
//
// The desired set sizes are also checked against the element counts first:
// a set that would overflow is left to the full path (where the kernel
// rejects it atomically, reporting ApplyError). Finally, if the sets to
// rewrite hold most of the ruleset's elements
// (Options.ElementSyncMaxChangePercent), a full replace is chosen instead.
//
// Any read error of the kernel planning yields an error; the caller falls
// back to a full replace.
func (a *Applier) planElements(rs *ir.Ruleset, p *program, gen string, now time.Time) (*elemPlan, error) {
	for i, s := range rs.Sets {
		// 2n+1 bounds the element count of n prefixes; count exactly only
		// near the size.
		if s.Size > 0 && 2*len(s.Elements)+1 <= int(s.Size) {
			continue
		}
		if n := p.sets[i].elementCount(); s.Size > 0 && n > int(s.Size) {
			return &elemPlan{full: fmt.Sprintf("set %q: %d interval elements exceed its size %d", s.Name, n, s.Size)}, nil
		}
	}
	c, err := a.opts.Dial(0)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	if a.mem != nil {
		marker, rgen, err := snapshotGen(c, func() (string, error) { return a.readGeneration(c) })
		if err == nil && marker == a.mem.gen {
			cur, info := a.mem.view(now)
			pl := a.planAgainst(cur, info, rs, gen, 0, now)
			pl.rulesetGen, pl.source = rgen, PlannedMemory
			pl.obs = &observed{cur: cur, info: info, rulesetGen: rgen}
			return pl, nil
		}
	}
	type state struct {
		cur  *ir.Ruleset
		info *kernelInfo
	}
	st, rgen, err := snapshotGen(c, func() (state, error) {
		cur, info, err := a.readState(c, true)
		return state{cur, info}, err
	})
	if err != nil {
		return nil, err
	}
	pl := a.planAgainst(st.cur, st.info, rs, gen, expiryTolerance, now)
	pl.rulesetGen, pl.source = rgen, PlannedKernel
	pl.obs = &observed{cur: st.cur, info: st.info, tolerance: expiryTolerance, rulesetGen: rgen}
	return pl, nil
}

// planAgainst compares rs with an observed table (see planElements).
// tolerance is how far element expiries may differ and still be equal; now
// is the time compile made element timeouts relative to.
func (a *Applier) planAgainst(cur *ir.Ruleset, info *kernelInfo, rs *ir.Ruleset, gen string, tolerance time.Duration, now time.Time) *elemPlan {
	switch {
	case cur == nil:
		return &elemPlan{full: "table does not exist"}
	case len(info.anomalies) > 0:
		return &elemPlan{full: "kernel table has objects this package does not create: " + strings.Join(info.anomalies, "; ")}
	case info.unrecognized > 0:
		return &elemPlan{full: fmt.Sprintf("%d unrecognized rule(s) in the kernel table", info.unrecognized)}
	case !info.metaChain:
		return &elemPlan{full: "marker chain " + MetaChain + " missing"}
	}
	want := Normalize(rs)
	if d := structureDiff(cur, want); d != "" {
		return &elemPlan{full: "structure differs: " + d}
	}
	for _, s := range rs.Sets {
		if got := info.setComments[s.Name]; got != s.Comment {
			return &elemPlan{full: fmt.Sprintf("set %q comment differs", s.Name)}
		}
		if got := info.timeoutSets[s.Name]; got != s.HasTimeouts() {
			return &elemPlan{full: fmt.Sprintf("set %q: timeout flag differs (kernel %v, desired %v)", s.Name, got, s.HasTimeouts())}
		}
	}
	// want and cur are in name order (Normalize); pl.changed holds indices
	// into rs.Sets (the order the program's sets are compiled in).
	index := make(map[string]int, len(rs.Sets))
	for i, s := range rs.Sets {
		index[s.Name] = i
	}
	pl := &elemPlan{}
	byIdx := map[int]int{} // index into rs.Sets -> index into want.Sets / cur.Sets
	for k := range want.Sets {
		i := index[want.Sets[k].Name]
		if ks := info.kernelSets[want.Sets[k].Name]; ks != nil && ks.garbage {
			pl.suspect = append(pl.suspect, want.Sets[k].Name)
		}
		if !slices.Equal(cur.Sets[k].Elements, want.Sets[k].Elements) ||
			!expiriesEqual(info.expires[rs.Sets[i].Name], rs.Sets[i].Expires, tolerance) {
			pl.changed = append(pl.changed, i)
			byIdx[i] = k
		}
	}
	slices.Sort(pl.changed)
	slices.Sort(pl.suspect)
	for _, i := range pl.changed {
		k := byIdx[i]
		w := want.Sets[k]
		w.Expires = rs.Sets[i].Expires
		d := setDelta{rebuild: true, why: noDeltaWhy(a.opts.KernelRelease)} // kernel < 5.0 (D21)
		if a.deltaSafe {
			d = planSetDelta(cur.Sets[k], w, info, tolerance, now)
		}
		pl.deltas = append(pl.deltas, d)
	}
	pl.noop = len(pl.changed) == 0 && info.marker == gen
	if pct := a.opts.ElementSyncMaxChangePercent; pct < 100 && len(pl.changed) > 0 {
		total, written := 0, 0
		for _, s := range rs.Sets {
			total += len(s.Elements)
		}
		for k, i := range pl.changed {
			written += pl.deltas[k].written(rs.Sets[i])
		}
		if total > ElementSyncFallbackFloor && written*100 >= pct*total {
			pl.full = fmt.Sprintf("most elements changed (%d%%: the update writes %d of %d elements; threshold %d%%)",
				written*100/total, written, total, pct)
		}
	}
	return pl
}

// expiriesEqual compares per-element expiries: the same elements expire, at
// times at most tolerance apart.
func expiriesEqual(got, want map[netip.Prefix]time.Time, tolerance time.Duration) bool {
	if len(got) != len(want) {
		return false
	}
	for p, w := range want {
		g, ok := got[p]
		if !ok {
			return false
		}
		if d := g.Sub(w); d > tolerance || d < -tolerance {
			return false
		}
	}
	return true
}

// structureDiff compares two normalized rulesets ignoring set elements (and
// their expiries). It returns "" if they are equal, otherwise a short
// description of the first difference.
func structureDiff(cur, want *ir.Ruleset) string {
	if cur.Table != want.Table {
		return fmt.Sprintf("table %q vs %q", cur.Table, want.Table)
	}
	if len(cur.Sets) != len(want.Sets) {
		return fmt.Sprintf("%d sets in the kernel, %d desired", len(cur.Sets), len(want.Sets))
	}
	for i := range want.Sets {
		c, w := cur.Sets[i], want.Sets[i]
		c.Elements, w.Elements = nil, nil
		c.Expires, w.Expires = nil, nil
		if !reflect.DeepEqual(c, w) {
			return fmt.Sprintf("set %d: kernel %q (family %d, size %d), desired %q (family %d, size %d)",
				i, c.Name, c.Family, c.Size, w.Name, w.Family, w.Size)
		}
	}
	if len(cur.Chains) != len(want.Chains) {
		return fmt.Sprintf("%d chains in the kernel, %d desired", len(cur.Chains), len(want.Chains))
	}
	for i := range want.Chains {
		c, w := cur.Chains[i], want.Chains[i]
		if c.Name != w.Name || c.Hook != w.Hook || c.Priority != w.Priority || c.Policy != w.Policy {
			return fmt.Sprintf("chain %d: kernel %q (hook %q priority %d policy %q), desired %q (hook %q priority %d policy %q)",
				i, c.Name, c.Hook, c.Priority, c.Policy, w.Name, w.Hook, w.Priority, w.Policy)
		}
		if len(c.Rules) != len(w.Rules) {
			return fmt.Sprintf("chain %q: %d rules in the kernel, %d desired", w.Name, len(c.Rules), len(w.Rules))
		}
		for j := range w.Rules {
			if !reflect.DeepEqual(c.Rules[j], w.Rules[j]) {
				return fmt.Sprintf("chain %q rule %d differs", w.Name, j)
			}
		}
	}
	return ""
}

// errRaced: a transaction committed between planning and sending.
var errRaced = errors.New("ruleset changed between reading and writing")

// fallback is why the element path could not apply a ruleset, and what a
// full replace can reuse from its plan.
type fallback struct {
	reason string
	// obs: the table state the plan was made against (nil if unknown or
	// stale); see observed.
	obs *observed
	// rebuild: existing sets the full replace must rebuild, with the
	// reason.
	rebuild map[string]string
	// suspect: see ApplyStats.suspect.
	suspect []string
}

// applyElements tries the element-only (or no-op) path. done reports that rs
// is now in effect; otherwise fb says why the caller must do a full replace.
// err is only returned for context cancellation. st carries ReadDuration in
// every case.
func (a *Applier) applyElements(ctx context.Context, rs *ir.Ruleset, p *program, gen string, now time.Time) (st ApplyStats, done bool, fb fallback, err error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return st, false, fb, err
		}
		t0 := time.Now()
		pl, err := a.planElements(rs, p, gen, now)
		st.ReadDuration += time.Since(t0)
		if err != nil {
			st.Planned = PlannedKernel
			return st, false, fallback{reason: "reading kernel state: " + err.Error()}, nil
		}
		st.Planned = pl.source
		if pl.full != "" {
			return st, false, fallback{reason: pl.full, obs: pl.obs, suspect: pl.suspect}, nil
		}
		st.suspect = pl.suspect
		if pl.noop {
			st.Mode = ModeNoop
			return st, true, fallback{}, nil
		}
		// A set that cannot be delta-updated is rebuilt by a full
		// replace; it is never flushed and refilled (D19).
		var why []string
		rebuild := map[string]string{}
		for k, i := range pl.changed {
			if d := pl.deltas[k]; d.rebuild {
				rebuild[rs.Sets[i].Name] = d.why
				why = append(why, fmt.Sprintf("set %q rebuilt: %s", rs.Sets[i].Name, d.why))
			}
		}
		if len(rebuild) > 0 {
			reason := strings.Join(why, "; ")
			if !a.deltaSafe {
				var names []string
				for _, i := range pl.changed {
					names = append(names, fmt.Sprintf("%q", rs.Sets[i].Name))
				}
				reason = noDeltaWhy(a.opts.KernelRelease) + " " + strings.Join(names, ", ")
			}
			return st, false, fallback{reason: reason, obs: pl.obs, rebuild: rebuild, suspect: pl.suspect}, nil
		}
		err = a.sendElements(p, pl)
		var ae *ApplyError
		if errors.As(err, &ae) {
			// The kernel rejected the delta (e.g. an element to delete is
			// not there: the table was edited behind the marker's back).
			// Nothing was committed; rebuild the changed sets.
			for _, i := range pl.changed {
				rebuild[rs.Sets[i].Name] = "delta rejected by the kernel"
			}
			return st, false, fallback{reason: "element delta rejected by the kernel (" + err.Error() + "); changed sets rebuilt",
				obs: pl.obs, rebuild: rebuild, suspect: pl.suspect}, nil
		}
		if errors.Is(err, errRaced) && attempt < elementRetries {
			continue
		}
		if err != nil {
			return st, false, fallback{reason: "element update failed: " + err.Error()}, nil
		}
		st.Mode, st.Transactions = ModeElements, 1
		st.SetsChanged = len(pl.changed)
		for k, i := range pl.changed {
			s, d := rs.Sets[i], pl.deltas[k]
			st.ChangedSets = append(st.ChangedSets, s.Name)
			st.ElementsWritten += d.written(s)
			st.ElementsDeleted += d.delN
		}
		return st, true, fallback{}, nil
	}
}

// sendElements sends the element-only batch for pl. Right before the
// batch is sent, the ruleset generation is compared with the one the plan
// was made for (errRaced if it moved), which narrows the window in which a
// concurrent change could go unnoticed to the time between that check and
// the kernel's commit.
func (a *Applier) sendElements(p *program, pl *elemPlan) error {
	c, err := a.opts.Dial(p.estimateElementBytes(pl))
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	if err := p.enqueueElements(c, pl, a.opts.ElementsPerMessage); err != nil {
		return fmt.Errorf("building batch: %w", err)
	}
	g, err := c.RulesetGen()
	if err != nil {
		return fmt.Errorf("ruleset generation: %w", err)
	}
	if g != pl.rulesetGen {
		return errRaced
	}
	if err := c.Flush(); err != nil {
		return &ApplyError{Table: p.table.Name, Err: err}
	}
	return nil
}

// enqueueElements adds the element-only update to c's pending batch: for
// each changed set its delta (delete elements, then add elements), in
// chunks of perMsg; then flush the marker chain and add the new marker
// rule. No set or chain is created, deleted or flushed except the marker
// chain, and nothing else is named.
func (p *program) enqueueElements(c Conn, pl *elemPlan, perMsg int) error {
	for k, i := range pl.changed {
		if err := enqueueDelta(c, p.sets[i].set, pl.deltas[k], perMsg); err != nil {
			return err
		}
	}
	m := p.marker()
	meta := &nft.Chain{Name: MetaChain, Table: p.table}
	c.FlushChain(meta)
	c.AddRule(&nft.Rule{Table: p.table, Chain: meta, Exprs: m.exprs, UserData: m.userData})
	return nil
}

// enqueueDelta adds set's delta d to c's pending batch: deletes, then adds,
// in chunks of perMsg elements. The set must exist.
func enqueueDelta(c Conn, set *nft.Set, d setDelta, perMsg int) error {
	if d.rebuild {
		panic("nftables: enqueueDelta: set " + set.Name + " needs a rebuild, not a delta")
	}
	s := *set
	s.ID = 0 // the set exists: refer to it by name only
	chunks := func(elems []nft.SetElement, send func(*nft.Set, []nft.SetElement) error) error {
		for j := 0; j < len(elems); j += perMsg {
			if err := send(&s, elems[j:min(j+perMsg, len(elems))]); err != nil {
				return fmt.Errorf("set %q: %w", s.Name, err)
			}
		}
		return nil
	}
	if err := chunks(d.del, c.SetDeleteElements); err != nil {
		return err
	}
	return chunks(d.add, c.SetAddElements)
}

// marker returns the marker rule (compile appends it last).
func (p *program) marker() ruleProgram {
	m := p.rules[len(p.rules)-1]
	if m.chain != MetaChain {
		panic("nftables: program does not end with the marker rule")
	}
	return m
}

// estimateElementBytes over-estimates the element-only batch size.
func (p *program) estimateElementBytes(pl *elemPlan) int {
	n := 64 << 10
	for k, i := range pl.changed {
		s, d := &p.sets[i], pl.deltas[k]
		n += 256 + (len(d.del)+len(d.add))*(int(s.set.KeyType.Bytes)+32)
	}
	return n
}
