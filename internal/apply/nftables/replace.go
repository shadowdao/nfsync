package nftables

import (
	"fmt"
	"strings"
	"time"

	nft "github.com/google/nftables"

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
//  2. swap: flush every chain, refill the desired sets that already existed
//     (flush set + add elements), delete the sets and chains that are no
//     longer wanted, and add the chains and rules. The table and a base
//     chain whose hook is unchanged are kept (re-registering a hook is not
//     needed, so it is not done).
//
// A set whose properties change (key type, size, timeout flag, comment)
// cannot be refilled in place and nftables cannot rename sets, so it is
// rebuilt under a staging name first: steps 1-2 with the staging name, then
// steps 1-2 again with the final name (step 2 then deletes the staging set
// and writes no elements). Between the two rounds the kernel enforces the
// new ruleset under the staging name.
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

// reusable reports whether the existing set have can be refilled in place
// to become want.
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
}

// fullReplace makes table rs.Table equal to rs (see the comment at the top
// of this file). gen is rs's fingerprint.
func (a *Applier) fullReplace(c Conn, rs *ir.Ruleset, gen string, now time.Time) (replaceStats, error) {
	var st replaceStats
	inv, err := readInventory(c, &nft.Table{Name: rs.Table, Family: nft.TableFamilyINet})
	if err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	p, err := compile(rs, gen, now)
	if err != nil {
		return st, fmt.Errorf("nftables: %w", err)
	}
	rename := map[string]string{}
	for _, sp := range p.sets {
		if inv.sets[sp.set.Name] != nil && !inv.reusable(sp.set) {
			rename[sp.set.Name] = stagingName(sp.set.Name, inv)
		}
	}
	rewrite := true
	if len(rename) > 0 {
		staged := renameSets(rs, rename)
		sp, err := compile(staged, Fingerprint(staged), now)
		if err != nil {
			return st, fmt.Errorf("nftables: %w", err)
		}
		if err := a.replaceRound(c, sp, inv, true, &st); err != nil {
			return st, err
		}
		if inv, err = readInventory(c, p.table); err != nil {
			return st, fmt.Errorf("nftables: %w", err)
		}
		// Every set kept from the staged round already holds its elements.
		rewrite = false
	}
	return st, a.replaceRound(c, p, inv, rewrite, &st)
}

// replaceRound runs steps 1 (create the missing sets) and 2 (swap) for p.
// Existing sets must be reusable for p. rewrite says whether existing sets
// are refilled; sets created in step 1 never are.
func (a *Applier) replaceRound(c Conn, p *program, inv inventory, rewrite bool, st *replaceStats) error {
	perMsg := a.opts.ElementsPerMessage
	created := map[string]bool{}
	for _, sp := range p.sets {
		if inv.sets[sp.set.Name] == nil {
			created[sp.set.Name] = true
		}
	}
	if len(created) > 0 {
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
	}

	// Step 2: swap.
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
	if rewrite {
		for i := range p.sets {
			sp := &p.sets[i]
			if created[sp.set.Name] {
				continue
			}
			c.FlushSet(sp.set)
			if err := addElements(c, sp, perMsg); err != nil {
				return err
			}
		}
	}
	if err := p.enqueueChainsAndRules(c); err != nil {
		return fmt.Errorf("nftables: building batch: %w", err)
	}
	if err := c.Flush(); err != nil {
		return &ApplyError{Table: p.table.Name, Err: err}
	}
	st.transactions++
	return nil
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
