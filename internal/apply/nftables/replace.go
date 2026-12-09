package nftables

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	nft "github.com/google/nftables"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// A full replace never lets a rule reference a set created in the same
// transaction.
//
// On some kernels (seen on 6.18 and 7.0; not on 7.3) a rule that is added
// in the same transaction as the named set it looks up does not match for
// a while after the commit, as if the set were empty: a deny rule lets its
// addresses through and an allow rule stops accepting them. The window grows
// with the set's size; with 50k-element sets, TestDatapathNeverOpensDuringUpdates
// measured 40% (amd64) and 3% (arm64) of an always-denied address's packets
// delivered across back-to-back full replaces. TestDiagLeak isolates it:
// refilling an existing set (flush + add elements) and re-adding rules that
// reference existing sets never leaked; creating a set and referencing it in
// one transaction leaked even when the old set stayed in place; creating the
// set in its own transaction first and then switching the rules to it in a
// second one never leaked. (Rules' anonymous sets, a few port or ICMP type
// elements each, showed no leak either.)
//
// So a full replace is a sequence of transactions, each of which leaves the
// kernel enforcing either the old or the new ruleset:
//
//  1. create: every desired set that does not exist yet, with its elements.
//     Nothing references them, so the datapath is unaffected.
//  2. swap: flush every chain, update the desired sets that already existed
//     by delta (delete the intervals that disappear, add the new ones; a
//     set whose elements are unchanged is not touched), delete the sets and
//     chains that are no longer wanted, and add the chains and rules. The
//     table and a base chain whose hook is unchanged are kept
//     (re-registering a hook is not needed, so it is not done).
//
// An existing set is never flushed and refilled while rules reference it
// (spec decision D19: on kernels 5.14-6.12 that let packets through, see
// delta.go). The deltas are planned against the table state the element
// path's plan read (memory or kernel; see planElements), and only if the
// kernel's ruleset generation has not moved since: the generation is
// checked before each transaction that writes a delta, and a race, or a
// delta the kernel rejects, restarts the replace without known contents.
//
// An existing set is rebuilt instead when its properties change (key type,
// size, timeout flag, comment), when its contents are not known (no plan,
// or a stale one), or when no delta is possible (expired elements the
// kernel may still hold, a rejected delta; delta.go). nftables cannot
// rename sets, so it is rebuilt under a staging name first: steps 1-2 with
// the staging name, then steps 1-2 again with the final name (step 2 then
// deletes the staging set and writes no elements). Between the two rounds
// the kernel enforces the new ruleset under the staging name. The set is
// created and filled in a transaction of its own each time and rules switch
// to it in the next one: TestDiagLeak shape G, which never let a packet
// through on any kernel measured (D16, D19).
//
// Objects nfsync never creates (flowtables, stateful objects) are left in
// place: with every rule replaced by nfsync's, nothing references them, so
// they cannot affect traffic.

// stageSuffix is appended to the name of a set rebuilt under a staging name.
const stageSuffix = "__stage"

// inventory is what a table holds, as far as a full replace is concerned.
type inventory struct {
	exists   bool
	chains   []*nft.Chain
	sets     map[string]*nft.Set // named sets, by name
	comments map[string]string   // set comments, by set name
}

// readInventory lists table t's chains and named sets (no set elements, no
// rules: cheap even for large sets).
func readInventory(c Conn, t *nft.Table) (inventory, error) {
	tabs, err := c.ListTablesOfFamily(nft.TableFamilyINet)
	if err != nil {
		return inventory{}, fmt.Errorf("listing tables: %w", err)
	}
	inv := inventory{sets: map[string]*nft.Set{}}
	for _, tb := range tabs {
		if tb.Name == t.Name {
			inv.exists = true
		}
	}
	if !inv.exists {
		return inv, nil
	}
	chains, err := c.ListChainsOfTableFamily(nft.TableFamilyINet)
	if err != nil {
		return inventory{}, fmt.Errorf("listing chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == t.Name {
			inv.chains = append(inv.chains, ch)
		}
	}
	sets, err := c.GetSets(t)
	if err != nil {
		return inventory{}, fmt.Errorf("listing sets: %w", err)
	}
	for _, s := range sets {
		// Anonymous sets belong to rules and go away with them.
		if s.Anonymous || strings.HasPrefix(s.Name, "__") {
			continue
		}
		inv.sets[s.Name] = s
	}
	if len(inv.sets) > 0 {
		if inv.comments, err = c.SetComments(t); err != nil {
			return inventory{}, fmt.Errorf("listing set comments: %w", err)
		}
	}
	return inv, nil
}

// reusable reports whether the existing set have can be kept (and updated
// by delta) to become want.
func (inv inventory) reusable(want *nft.Set) bool {
	have := inv.sets[want.Name]
	if have == nil {
		return false
	}
	return have.KeyType.Name == want.KeyType.Name && have.Interval && !have.Constant && !have.IsMap &&
		!have.Dynamic && !have.Concatenation && !have.AutoMerge && !have.Counter && have.Timeout == 0 &&
		have.HasTimeout == want.HasTimeout && have.Size == want.Size && inv.comments[want.Name] == want.Comment
}

// sameHook reports whether the existing chain have can stay in place for
// the desired base chain want (same hook, priority and type).
func sameHook(have, want *nft.Chain) bool {
	if have.Hooknum == nil || want.Hooknum == nil || have.Priority == nil || want.Priority == nil {
		return false
	}
	return *have.Hooknum == *want.Hooknum && *have.Priority == *want.Priority && have.Type == want.Type
}

// replaceStats is what a full replace did.
type replaceStats struct {
	transactions int
	// written, deleted: see ApplyStats.ElementsWritten / ElementsDeleted.
	written, deleted int
	// changed: sets written (created, rebuilt or delta-updated); rebuilt:
	// existing sets rebuilt under a staging name; fresh: sets created
	// under their final name (new or rebuilt). Each in ruleset order.
	changed, rebuilt, fresh []string
	// retried says why the replace was restarted without known contents
	// ("" if it was not).
	retried string
}

// fullReplace makes table rs.Table equal to rs (see the comment at the top
// of this file). gen is rs's fingerprint. obs is the table state the
// element path planned against (nil: unknown) and rebuild the existing sets
// that must be rebuilt whatever obs says.
func (a *Applier) fullReplace(c Conn, rs *ir.Ruleset, gen string, now time.Time, obs *observed, rebuild map[string]string) (replaceStats, error) {
	st, err := a.replaceOnce(c, rs, gen, now, obs, rebuild)
	var ae *ApplyError
	if err != nil && st.deltas && (errors.As(err, &ae) && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTEMPTY)) || errors.Is(err, errRaced)) {
		// The deltas were planned against a state the kernel no longer
		// holds (ENOENT: an element to delete is not there; a missing
		// jump target gives ENOENT too, and then the retry fails the same
		// way) or that moved since, or the kernel refused a valid delta
		// (ENOTEMPTY: EL8's 4.18 interval backend reports a false overlap
		// depending on the set's history, spec D20; the intervals nfsync
		// writes never overlap). Rebuild every existing set instead.
		// Other rejections would fail again and are not retried.
		st2, err2 := a.replaceOnce(c, rs, gen, now, nil, nil)
		st2.transactions += st.transactions
		st2.retried = err.Error()
		return st2.replaceStats, err2
	}
	return st.replaceStats, err
}

// onceStats is replaceStats plus whether the attempt wrote deltas.
type onceStats struct {
	replaceStats
	deltas bool
}

func (a *Applier) replaceOnce(c Conn, rs *ir.Ruleset, gen string, now time.Time, obs *observed, rebuild map[string]string) (onceStats, error) {
	var st onceStats
	t := &nft.Table{Name: rs.Table, Family: nft.TableFamilyINet}
	inv, rgen, err := snapshotGen(c, func() (inventory, error) { return readInventory(c, t) })
	if err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	if obs != nil && obs.rulesetGen != rgen {
		obs = nil // stale
	}
	p, err := compile(rs, gen, now)
	if err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	want := Normalize(rs)
	expires := make(map[string]map[netip.Prefix]time.Time, len(rs.Sets))
	for _, s := range rs.Sets {
		expires[s.Name] = s.Expires
	}
	rename := map[string]string{}
	deltas := map[string]setDelta{}
	for _, s := range want.Sets {
		sp := p.set(s.Name)
		if inv.sets[s.Name] == nil {
			continue // created in step 1
		}
		if why := rebuild[s.Name]; why != "" || !inv.reusable(sp.set) {
			rename[s.Name] = stagingName(s.Name, inv)
			continue
		}
		s.Expires = expires[s.Name]
		d, changed := obs.setUpdate(s, now)
		switch {
		case !changed:
		case d.rebuild || !a.deltaSafe: // no delta possible, or kernel < 5.0 (D21)
			rename[s.Name] = stagingName(s.Name, inv)
		default:
			deltas[s.Name] = d
		}
	}
	st.deltas = len(deltas) > 0
	for _, sp := range p.sets {
		name := sp.set.Name
		switch {
		case rename[name] != "":
			st.rebuilt = append(st.rebuilt, name)
			st.changed = append(st.changed, name)
			st.written += 2 * len(sp.prefixes)
		case inv.sets[name] == nil:
			st.changed = append(st.changed, name)
			st.written += len(sp.prefixes)
		case hasKey(deltas, name):
			st.changed = append(st.changed, name)
			st.written += deltas[name].delN + deltas[name].addN
			st.deleted += deltas[name].delN
		}
		if rename[name] != "" || inv.sets[name] == nil {
			st.fresh = append(st.fresh, name)
		}
	}
	if len(rename) == 0 {
		return st, a.replaceRound(c, p, inv, deltas, rgen, &st.replaceStats)
	}
	staged := renameSets(rs, rename)
	sp, err := compile(staged, Fingerprint(staged), now)
	if err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	if err := a.replaceRound(c, sp, inv, deltas, rgen, &st.replaceStats); err != nil {
		return st, err
	}
	if inv, err = readInventory(c, p.table); err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	// Every set kept from the staged round already holds its elements.
	return st, a.replaceRound(c, p, inv, nil, 0, &st.replaceStats)
}

func hasKey[V any](m map[string]V, k string) bool {
	_, ok := m[k]
	return ok
}

// set returns the program of the set named name.
func (p *program) set(name string) *setProgram {
	for i := range p.sets {
		if p.sets[i].set.Name == name {
			return &p.sets[i]
		}
	}
	panic("nftables: no set " + name + " in program")
}

// replaceRound runs steps 1 (create the missing sets) and 2 (swap) for p.
// Existing sets must be reusable for p; those in deltas are updated by
// their delta in step 2, the others are not written. With deltas, the
// kernel's ruleset generation must still be rgen before step 1 and must not
// move between steps 1 and 2 (errRaced otherwise; checked before each
// batch is built, so a failed check leaves nothing queued).
func (a *Applier) replaceRound(c Conn, p *program, inv inventory, deltas map[string]setDelta, rgen uint32, st *replaceStats) error {
	perMsg := a.opts.ElementsPerMessage
	check := func() error {
		if len(deltas) == 0 {
			return nil
		}
		g, err := c.RulesetGen()
		if err != nil {
			return fmt.Errorf("nftables: ruleset generation: %w", err)
		}
		if g != rgen {
			return errRaced
		}
		return nil
	}
	created := map[string]bool{}
	for _, sp := range p.sets {
		if inv.sets[sp.set.Name] == nil {
			created[sp.set.Name] = true
		}
	}
	if len(created) > 0 {
		if err := check(); err != nil {
			return err
		}
		c.AddTable(p.table)
		for i := range p.sets {
			sp := &p.sets[i]
			if !created[sp.set.Name] {
				continue
			}
			if err := c.AddSet(sp.set, nil); err != nil {
				return fmt.Errorf("nftables: building batch: set %q: %w", sp.set.Name, err)
			}
			if err := addElements(c, sp, perMsg); err != nil {
				return err
			}
		}
		if err := c.Flush(); err != nil {
			return &ApplyError{Table: p.table.Name, Err: err}
		}
		st.transactions++
		if len(deltas) > 0 {
			// The generation our own commit produced: step 2's deltas are
			// still valid only if it does not move again.
			g, err := c.RulesetGen()
			if err != nil {
				return fmt.Errorf("nftables: ruleset generation: %w", err)
			}
			rgen = g
		}
	}

	// Step 2: swap. The generation is checked before anything is queued
	// (a failed check must not leave a half-built batch on c). If it
	// fails, the sets step 1 created (unreferenced) are deleted again, so
	// a failed replace leaves the table as it was.
	if err := check(); err != nil {
		dropCreated(c, p.table, created)
		return err
	}
	c.AddTable(p.table)
	want := map[string]*nft.Chain{}
	for _, ch := range p.chains {
		if ch.Hooknum != nil {
			want[ch.Name] = ch
		}
	}
	keep := map[string]bool{}
	for _, sp := range p.sets {
		keep[sp.set.Name] = true
	}
	for _, ch := range inv.chains {
		c.FlushChain(&nft.Chain{Name: ch.Name, Table: p.table})
	}
	for name := range inv.sets {
		if !keep[name] {
			c.DelSet(&nft.Set{Name: name, Table: p.table})
		}
	}
	for _, ch := range inv.chains {
		if w := want[ch.Name]; w != nil && sameHook(ch, w) {
			continue
		}
		c.DelChain(&nft.Chain{Name: ch.Name, Table: p.table})
	}
	for i := range p.sets {
		sp := &p.sets[i]
		if d, ok := deltas[sp.set.Name]; ok && !created[sp.set.Name] {
			if err := enqueueDelta(c, sp.set, d, perMsg); err != nil {
				return fmt.Errorf("nftables: building batch: %w", err)
			}
		}
	}
	if err := p.enqueueChainsAndRules(c); err != nil {
		return fmt.Errorf("nftables: building batch: %w", err)
	}
	if err := c.Flush(); err != nil {
		dropCreated(c, p.table, created)
		return &ApplyError{Table: p.table.Name, Err: err}
	}
	st.transactions++
	return nil
}

// dropCreated deletes the sets a round's step 1 created when its step 2
// failed (best effort: nothing references them, and a later replace
// deletes any set it does not want anyway).
func dropCreated(c Conn, t *nft.Table, created map[string]bool) {
	if len(created) == 0 {
		return
	}
	for name := range created {
		c.DelSet(&nft.Set{Name: name, Table: t})
	}
	_ = c.Flush()
}

func addElements(c Conn, sp *setProgram, perMsg int) error {
	elems := sp.elements()
	for i := 0; i < len(elems); i += perMsg {
		if err := c.SetAddElements(sp.set, elems[i:min(i+perMsg, len(elems))]); err != nil {
			return fmt.Errorf("nftables: building batch: set %q: %w", sp.set.Name, err)
		}
	}
	return nil
}

// stagingName returns a name for rebuilding set name that is not in use.
func stagingName(name string, inv inventory) string {
	for i := 1; ; i++ {
		s := name + stageSuffix
		if i > 1 {
			s += fmt.Sprint(i)
		}
		if inv.sets[s] == nil {
			return s
		}
	}
}

// renameSets returns a copy of rs with the sets in rename (old -> new name)
// renamed, and the rules' references to them.
func renameSets(rs *ir.Ruleset, rename map[string]string) *ir.Ruleset {
	out := *rs
	out.Sets = make([]ir.Set, len(rs.Sets))
	for i, s := range rs.Sets {
		if n, ok := rename[s.Name]; ok {
			s.Name = n
		}
		out.Sets[i] = s
	}
	out.Chains = make([]ir.Chain, len(rs.Chains))
	for i, ch := range rs.Chains {
		ch.Rules = append([]ir.Rule(nil), ch.Rules...)
		for j := range ch.Rules {
			if n, ok := rename[ch.Rules[j].Match.SrcSet]; ok {
				ch.Rules[j].Match.SrcSet = n
			}
		}
		out.Chains[i] = ch
	}
	return &out
}
