package nftables

import (
	"context"
	"errors"
	"fmt"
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
	// rewritten (flush set + add elements per changed set, in one batch).
	ModeElements = "elements"
	// ModeNoop: the kernel already held exactly the ruleset; nothing was
	// written.
	ModeNoop = "noop"
)

// ApplyStats describes the last successful Apply.
type ApplyStats struct {
	// Mode is ModeFull, ModeElements or ModeNoop.
	Mode string
	// Reason says why a full replace was chosen ("" for the other modes),
	// e.g. "table does not exist" or "structure differs: chain \"pol_web\"
	// rule 2 differs". Useful in logs.
	Reason string
	// SetsChanged is the number of named sets written: the sets whose
	// elements differed (ModeElements), every set (ModeFull), 0 (ModeNoop).
	SetsChanged int
	// ChangedSets names those sets, in ruleset order.
	ChangedSets []string
	// ElementsWritten is the number of IR elements (prefixes) written to
	// those sets. (Each prefix is one or two interval elements in the
	// kernel.)
	ElementsWritten int
	// ReadDuration is the time spent reading the kernel's table to choose
	// the path (0 when element sync is disabled).
	ReadDuration time.Duration
	// Duration is the time Apply took in total, including ReadDuration.
	Duration time.Duration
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
	return st
}

// elementRetries bounds how often the element path is re-planned when a
// transaction (by anyone) committed between reading the kernel state and
// sending the batch.
const elementRetries = 3

// elemPlan is the outcome of planElements.
type elemPlan struct {
	// full is non-empty when a full replace is needed; it says why.
	full string
	// noop: the kernel already holds rs including its marker.
	noop bool
	// changed are indexes (into rs.Sets / program.sets) of the sets whose
	// elements differ.
	changed []int
	// rulesetGen is the kernel ruleset generation the plan was made for.
	rulesetGen uint32
}

// planElements decides whether rs can be applied as an element-only update.
//
// The kernel's table is read with the same machinery as Current (dumps
// bracketed by ruleset generation reads, retried until consistent), plus
// the set comments and the marker. The update is element-only when the
// kernel's structure equals the desired structure, where structure is
// everything except set elements and the generation marker:
//
//   - Normalize(rs) and the read-back IR are compared with set elements
//     stripped: table, sets (order, names, families, sizes), chains (order,
//     names, hooks, priorities, policies) and every rule as decoded;
//   - set comments (not part of Current) are compared separately;
//   - the read-back must contain nothing the IR cannot express: no rule
//     that does not decode (UnrecognizedVerdict), no set with flags or key
//     types compile does not create (map, timeout, constant, ...), no base
//     chain of another type, and a regular marker chain must exist (the
//     batch flushes and refills it).
//
// The desired set sizes are also checked against the element counts first:
// a set that would overflow is left to the full path (where the kernel
// rejects it atomically, reporting ApplyError).
//
// Any read error yields an error; the caller falls back to a full replace.
func (a *Applier) planElements(rs *ir.Ruleset, p *program, gen string) (*elemPlan, error) {
	for i, s := range rs.Sets {
		if s.Size > 0 && len(p.sets[i].elems) > int(s.Size) {
			return &elemPlan{full: fmt.Sprintf("set %q: %d interval elements exceed its size %d", s.Name, len(p.sets[i].elems), s.Size)}, nil
		}
	}
	c, err := a.opts.Dial(0)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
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
	cur, info := st.cur, st.info
	switch {
	case cur == nil:
		return &elemPlan{full: "table does not exist"}, nil
	case len(info.anomalies) > 0:
		return &elemPlan{full: "kernel table has objects this package does not create: " + strings.Join(info.anomalies, "; ")}, nil
	case info.unrecognized > 0:
		return &elemPlan{full: fmt.Sprintf("%d unrecognized rule(s) in the kernel table", info.unrecognized)}, nil
	case !info.metaChain:
		return &elemPlan{full: "marker chain " + MetaChain + " missing"}, nil
	}
	want := Normalize(rs)
	if d := structureDiff(cur, want); d != "" {
		return &elemPlan{full: "structure differs: " + d}, nil
	}
	for _, s := range rs.Sets {
		if got := info.setComments[s.Name]; got != s.Comment {
			return &elemPlan{full: fmt.Sprintf("set %q comment differs", s.Name)}, nil
		}
	}
	pl := &elemPlan{rulesetGen: rgen}
	for i := range want.Sets {
		if !slices.Equal(cur.Sets[i].Elements, want.Sets[i].Elements) {
			pl.changed = append(pl.changed, i)
		}
	}
	pl.noop = len(pl.changed) == 0 && info.marker == gen
	return pl, nil
}

// structureDiff compares two normalized rulesets ignoring set elements. It
// returns "" if they are equal, otherwise a short description of the first
// difference.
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

// applyElements tries the element-only (or no-op) path. done reports that rs
// is now in effect; otherwise reason says why the caller must do a full
// replace. err is only returned for context cancellation. st carries
// ReadDuration in every case.
func (a *Applier) applyElements(ctx context.Context, rs *ir.Ruleset, p *program, gen string) (st ApplyStats, done bool, reason string, err error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return st, false, "", err
		}
		t0 := time.Now()
		pl, err := a.planElements(rs, p, gen)
		st.ReadDuration += time.Since(t0)
		if err != nil {
			return st, false, "reading kernel state: " + err.Error(), nil
		}
		if pl.full != "" {
			return st, false, pl.full, nil
		}
		if pl.noop {
			st.Mode = ModeNoop
			return st, true, "", nil
		}
		err = a.sendElements(p, pl)
		if errors.Is(err, errRaced) && attempt < elementRetries {
			continue
		}
		if err != nil {
			return st, false, "element update failed: " + err.Error(), nil
		}
		st.Mode = ModeElements
		st.SetsChanged = len(pl.changed)
		for _, i := range pl.changed {
			st.ChangedSets = append(st.ChangedSets, rs.Sets[i].Name)
			st.ElementsWritten += len(rs.Sets[i].Elements)
		}
		return st, true, "", nil
	}
}

// sendElements sends the element-only batch for pl. Right before the
// batch is sent, the ruleset generation is compared with the one the plan
// was made for (errRaced if it moved), which narrows the window in which a
// concurrent change could go unnoticed to the time between that check and
// the kernel's commit.
func (a *Applier) sendElements(p *program, pl *elemPlan) error {
	c, err := a.opts.Dial(p.estimateElementBytes(pl.changed))
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	if err := p.enqueueElements(c, pl.changed, a.opts.ElementsPerMessage); err != nil {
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
// each changed set, flush set + add elements (in chunks of perMsg); then
// flush the marker chain and add the new marker rule. Nothing is created or
// deleted, and nothing else is named.
func (p *program) enqueueElements(c Conn, changed []int, perMsg int) error {
	for _, i := range changed {
		sp := p.sets[i]
		s := *sp.set
		s.ID = 0 // the set exists: refer to it by name only
		c.FlushSet(&s)
		for j := 0; j < len(sp.elems); j += perMsg {
			if err := c.SetAddElements(&s, sp.elems[j:min(j+perMsg, len(sp.elems))]); err != nil {
				return fmt.Errorf("set %q: %w", s.Name, err)
			}
		}
	}
	m := p.marker()
	meta := &nft.Chain{Name: MetaChain, Table: p.table}
	c.FlushChain(meta)
	c.AddRule(&nft.Rule{Table: p.table, Chain: meta, Exprs: m.exprs, UserData: m.userData})
	return nil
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
func (p *program) estimateElementBytes(changed []int) int {
	n := 64 << 10
	for _, i := range changed {
		s := p.sets[i]
		n += 256 + len(s.elems)*(int(s.set.KeyType.Bytes)+32)
	}
	return n
}
