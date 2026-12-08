package nftables

import (
	"fmt"
	"strings"

	nft "github.com/google/nftables"
)

// A full replace swaps the table's contents in one transaction WITHOUT
// deleting the table or its base chain.
//
// It used to be `add table; delete table; add table; <everything>`. That
// is one atomic transaction as far as rules and sets are concerned, but it
// also unregisters the old base chain's netfilter hook and registers a new
// one. On some kernels (seen on 6.18 and 7.0, not on 7.3) packets passed
// during such a transaction that both the old and the new ruleset drop:
// TestDatapathNeverOpensDuringUpdates measured 43% of an always-denied
// address's packets delivered across back-to-back full replaces.
//
// Keeping the base chain means the hook is never touched: every change
// (flushed and re-added rules, deleted and re-created sets and regular
// chains) is a generation-masked change that the datapath switches over at
// commit in one step, exactly like the element path, which never leaked.
//
// The batch, for an existing table:
//
//	add table                         (no-op)
//	flush chain <every chain>         (all rules go; jumps and set references with them)
//	delete set <every named set>      (same names are re-created below)
//	delete chain <every chain>        except a base chain whose hook, priority
//	                                  and type equal the desired one: it is kept
//	<sets + elements, chains, rules>  as for a new table; add chain on the kept
//	                                  base chain only updates its policy
//
// Objects nfsync never creates (flowtables, stateful objects) are left in
// place: with every rule replaced by nfsync's, nothing references them, so
// they cannot affect traffic.

// inventory is the part of a table a full replace has to remove.
type inventory struct {
	exists bool
	chains []*nft.Chain
	sets   []*nft.Set
}

// readInventory lists table t's chains and named sets (no set elements, no
// rules: cheap even for large sets).
func readInventory(c Conn, t *nft.Table) (inventory, error) {
	tabs, err := c.ListTablesOfFamily(nft.TableFamilyINet)
	if err != nil {
		return inventory{}, fmt.Errorf("listing tables: %w", err)
	}
	var inv inventory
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
		if s.Anonymous || strings.HasPrefix(s.Name, "__set") {
			continue
		}
		inv.sets = append(inv.sets, s)
	}
	return inv, nil
}

// sameHook reports whether the existing chain have can stay in place for
// the desired base chain want (same hook, priority and type).
func sameHook(have, want *nft.Chain) bool {
	if have.Hooknum == nil || want.Hooknum == nil || have.Priority == nil || want.Priority == nil {
		return false
	}
	return *have.Hooknum == *want.Hooknum && *have.Priority == *want.Priority && have.Type == want.Type
}

// enqueueReplace adds the batch that makes the table equal to p, given what
// the table holds now.
func (p *program) enqueueReplace(c Conn, inv inventory, perMsg int) error {
	c.AddTable(p.table)
	if inv.exists {
		want := map[string]*nft.Chain{}
		for _, ch := range p.chains {
			if ch.Hooknum != nil {
				want[ch.Name] = ch
			}
		}
		for _, ch := range inv.chains {
			c.FlushChain(&nft.Chain{Name: ch.Name, Table: p.table})
		}
		for _, s := range inv.sets {
			c.DelSet(&nft.Set{Name: s.Name, Table: p.table})
		}
		for _, ch := range inv.chains {
			if w := want[ch.Name]; w != nil && sameHook(ch, w) {
				continue
			}
			c.DelChain(&nft.Chain{Name: ch.Name, Table: p.table})
		}
	}
	return p.enqueueBody(c, perMsg)
}
