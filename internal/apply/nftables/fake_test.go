package nftables

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// fakeKernel is an in-memory stand-in for nf_tables that understands the
// subset of operations the applier batches. It records every call and, on
// Flush, commits the batch to its state (or fails it whole when failFlush is
// set), so tests can check batch shape and read-back without privileges.
type fakeKernel struct {
	calls     []string
	failFlush error
	tables    map[string]*fakeTable // committed state, by name (inet only)
	anonSeq   int
	gen       uint32
	// beforeFlush, if set, runs at the start of every Flush (tests use it
	// to simulate a concurrent transaction).
	beforeFlush func()
	// onRulesetGen, if set, runs at the start of every RulesetGen.
	onRulesetGen func()
	// failList makes ListTablesOfFamily fail (read errors).
	failList error
	// clock, if set, is the kernel's time: elements with a timeout expire
	// (GetSetElements reports the time left and omits expired elements).
	// Without it, elements report their full timeout as left.
	clock func() time.Time
	// gcAfter, if set (with clock), is the kernel's garbage collection
	// delay: an interval whose start element expired at least gcAfter ago
	// is removed (start and end) before every commit and read. Without
	// it, expired elements stay in the set (never collected).
	gcAfter time.Duration
	// rejectTimeouts makes a Flush that creates a set with the timeout flag
	// fail with EOPNOTSUPP (a kernel without timeout support).
	rejectTimeouts bool
	// reads counts GetSets and GetSetElements calls.
	reads int
	// sameTxLookups records rules that look up a named set created in the
	// same transaction, which some kernels do not match for a while after
	// the commit (see replace.go). The applier must never do it.
	sameTxLookups []string
	// liveRefills records transactions that flush a named set some rule
	// of the committed state looks up, or delete all of its elements and
	// add them back: on kernels 5.14-6.12 lookups miss during such a
	// commit (spec decision D19). The applier must never do it.
	liveRefills []string
	// txDeleted / txReadded: per set, the element keys (keyOf) the
	// transaction being committed deleted / deleted and added back.
	txDeleted, txReadded map[string]map[string]bool
	// txAdded: per set, the element keys the transaction added.
	txAdded map[string]map[string]bool
	// noLiveWrites simulates the kernel < 5.0 policy check (spec D21):
	// any element added to or deleted from a set a committed rule looks up
	// is recorded in liveRefills too.
	noLiveWrites bool
	// expectViolations exempts this kernel from the package-wide check in
	// TestMain (tests of the checks themselves).
	expectViolations bool
}

// allFakes are the fake kernels created by the package's tests; TestMain
// fails the run if any of them recorded a sameTxLookups or liveRefills
// violation.
var allFakes []*fakeKernel

// unitTestKernel is the kernel release appliers assume in this package's
// tests unless a test sets Options.KernelRelease: the fake kernel's
// behaviour must not depend on the host (these tests also run as root on
// EL8 with -tags integration).
const unitTestKernel = "6.18.0-nfsync-unit-test"

func TestMain(m *testing.M) {
	kernelRelease = func() string { return unitTestKernel }
	code := m.Run()
	bad := 0
	for _, k := range allFakes {
		if k.expectViolations {
			continue
		}
		for _, v := range k.sameTxLookups {
			fmt.Fprintf(os.Stderr, "FAIL: fake kernel: rule looks up a set created in the same transaction: %s\n", v)
			bad++
		}
		for _, v := range k.liveRefills {
			fmt.Fprintf(os.Stderr, "FAIL: fake kernel: set referenced by a live rule refilled: %s\n", v)
			bad++
		}
	}
	if bad > 0 && code == 0 {
		code = 1
	}
	os.Exit(code)
}

func keyOf(e nft.SetElement) string { return fmt.Sprintf("%x/%v", e.Key, e.IntervalEnd) }

// liveUser returns a rule of the committed state of table that looks up
// the named set name, or "".
func (k *fakeKernel) liveUser(table, name string) string {
	t := k.tables[table]
	if t == nil {
		return ""
	}
	for ch, rs := range t.rules {
		for _, r := range rs {
			if usesSet(r, name) {
				return ch
			}
		}
	}
	return ""
}

func (k *fakeKernel) now() time.Time {
	if k.clock == nil {
		return time.Time{}
	}
	return k.clock()
}

type fakeTable struct {
	sets   []*fakeSet
	chains []*nft.Chain
	rules  map[string][]*nft.Rule
}

type fakeSet struct {
	set   nft.Set
	elems []nft.SetElement
	// deadlines[i] is when elems[i] expires (zero: never).
	deadlines []time.Time
}

// add adds elements like the kernel without NLM_F_EXCL: an element whose
// key and interval-end flag the set already holds is ignored (the existing
// one stays, with its timeout), even if it has expired but was not
// garbage-collected (older kernels; this fake never collects).
func (fs *fakeSet) add(now time.Time, vs []nft.SetElement) {
	for _, v := range vs {
		if fs.find(v) >= 0 {
			continue
		}
		var d time.Time
		if fs.set.HasTimeout && v.Timeout != 0 {
			d = now.Add(v.Timeout)
		}
		fs.elems = append(fs.elems, v)
		fs.deadlines = append(fs.deadlines, d)
	}
}

// find returns the index of the element with v's key and interval-end
// flag, or -1.
func (fs *fakeSet) find(v nft.SetElement) int {
	return slices.IndexFunc(fs.elems, func(e nft.SetElement) bool {
		return e.IntervalEnd == v.IntervalEnd && bytes.Equal(e.Key, v.Key)
	})
}

// del deletes exactly the elements vs (key and interval-end flag), like the
// kernel: an element that is not there, or has expired, is ENOENT and fails
// the transaction.
func (fs *fakeSet) del(now time.Time, vs []nft.SetElement) error {
	for _, v := range vs {
		i := fs.find(v)
		if i < 0 {
			return fmt.Errorf("%w (ENOENT): element %x end=%v not in set %s", unix.ENOENT, v.Key, v.IntervalEnd, fs.set.Name)
		}
		if d := fs.deadlines[i]; !d.IsZero() && !d.After(now) {
			return fmt.Errorf("%w (ENOENT): element %x in set %s has expired", unix.ENOENT, v.Key, fs.set.Name)
		}
		fs.elems = slices.Delete(fs.elems, i, i+1)
		fs.deadlines = slices.Delete(fs.deadlines, i, i+1)
	}
	return nil
}

// check is the fake's stand-in for the kernel's interval overlap checks,
// run at commit on every named interval set: every element, expired or
// not, must form well-nested intervals (nft's leading zero end element
// allowed), with no end element closing nothing.
func (fs *fakeSet) check() error {
	if !fs.set.Interval || fs.set.Anonymous {
		return nil
	}
	d, err := decodeIntervals(fs.elems, int(fs.set.KeyType.Bytes))
	if err != nil {
		return fmt.Errorf("EEXIST/ENOTEMPTY: set %s: %w", fs.set.Name, err)
	}
	if d.strayEnds > 0 {
		return fmt.Errorf("set %s: %d end element(s) closing nothing", fs.set.Name, d.strayEnds)
	}
	if d.zeroEnd && len(d.ranges) > 0 && isZero(d.ranges[0].first) {
		return fmt.Errorf("set %s: leading zero end element next to an interval starting at zero", fs.set.Name)
	}
	return nil
}

func newFakeKernel() *fakeKernel {
	k := &fakeKernel{tables: map[string]*fakeTable{}}
	allFakes = append(allFakes, k)
	return k
}

func (k *fakeKernel) dial(int) (Conn, error) { return &fakeConn{k: k}, nil }

// fakeConn is one connection: like a netlink socket, it holds its own
// pending batch, which is lost when the connection is dropped unflushed.
type fakeConn struct {
	k       *fakeKernel
	pending []func(map[string]*fakeTable) error
	// pendingTimeoutSet: the pending batch creates a set with the timeout
	// flag.
	pendingTimeoutSet bool
	// pendingSets: named sets created in the pending batch.
	pendingSets map[string]bool
}

func (c *fakeConn) rec(format string, args ...any) {
	c.k.calls = append(c.k.calls, fmt.Sprintf(format, args...))
}
func (c *fakeConn) queue(f func(map[string]*fakeTable) error) {
	c.pending = append(c.pending, f)
}

func (c *fakeConn) AddTable(t *nft.Table) *nft.Table {
	c.rec("add table %d %s", t.Family, t.Name)
	c.queue(func(ts map[string]*fakeTable) error {
		if ts[t.Name] == nil {
			ts[t.Name] = &fakeTable{rules: map[string][]*nft.Rule{}}
		}
		return nil
	})
	return t
}

func (c *fakeConn) DelTable(t *nft.Table) {
	c.rec("delete table %d %s", t.Family, t.Name)
	c.queue(func(ts map[string]*fakeTable) error {
		if ts[t.Name] == nil {
			return errors.New("ENOENT")
		}
		delete(ts, t.Name)
		return nil
	})
}

func (c *fakeConn) AddSet(s *nft.Set, vals []nft.SetElement) error {
	if !s.Anonymous {
		if c.pendingSets == nil {
			c.pendingSets = map[string]bool{}
		}
		c.pendingSets[s.Name] = true
	}
	if s.HasTimeout {
		c.pendingTimeoutSet = true
		c.rec("add set %s %s id=%d anon=%v interval=%v timeout=true n=%d", s.Table.Name, s.Name, s.ID, s.Anonymous, s.Interval, len(vals))
	} else {
		c.rec("add set %s %s id=%d anon=%v interval=%v n=%d", s.Table.Name, s.Name, s.ID, s.Anonymous, s.Interval, len(vals))
	}
	cp := *s
	vs := slices.Clone(vals)
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[cp.Table.Name]
		if t == nil {
			return errors.New("ENOENT table")
		}
		if cp.Anonymous {
			cp.Name = fmt.Sprintf("__set%d", c.k.anonSeq)
			c.k.anonSeq++
		}
		fs := &fakeSet{set: cp}
		fs.add(c.k.now(), vs)
		t.sets = append(t.sets, fs)
		return nil
	})
	return nil
}

func (c *fakeConn) SetAddElements(s *nft.Set, vals []nft.SetElement) error {
	c.rec("add elements %s %s n=%d", s.Table.Name, s.Name, len(vals))
	vs := slices.Clone(vals)
	name, table := s.Name, s.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		for _, fs := range t.sets {
			if fs.set.Name == name {
				if ch := c.k.liveUser(table, name); c.k.noLiveWrites && ch != "" {
					c.k.liveRefills = append(c.k.liveRefills, fmt.Sprintf("%d elements added to live set %s (looked up by chain %s)", len(vs), name, ch))
				}
				if c.k.txAdded[name] == nil {
					c.k.txAdded[name] = map[string]bool{}
				}
				for _, v := range vs {
					c.k.txAdded[name][keyOf(v)] = true
					if c.k.txDeleted[name][keyOf(v)] {
						if c.k.txReadded[name] == nil {
							c.k.txReadded[name] = map[string]bool{}
						}
						c.k.txReadded[name][keyOf(v)] = true
					}
				}
				fs.add(c.k.now(), vs)
				return nil
			}
		}
		return errors.New("ENOENT set")
	})
	return nil
}

func (c *fakeConn) SetDeleteElements(s *nft.Set, vals []nft.SetElement) error {
	c.rec("delete elements %s %s n=%d", s.Table.Name, s.Name, len(vals))
	vs := slices.Clone(vals)
	name, table := s.Name, s.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		for _, fs := range t.sets {
			if fs.set.Name == name && !fs.set.Anonymous {
				if ch := c.k.liveUser(table, name); c.k.noLiveWrites && ch != "" {
					c.k.liveRefills = append(c.k.liveRefills, fmt.Sprintf("%d elements deleted from live set %s (looked up by chain %s)", len(vs), name, ch))
				}
				if c.k.txDeleted[name] == nil {
					c.k.txDeleted[name] = map[string]bool{}
				}
				for _, v := range vs {
					c.k.txDeleted[name][keyOf(v)] = true
				}
				return fs.del(c.k.now(), vs)
			}
		}
		return errors.New("ENOENT set")
	})
	return nil
}

func (c *fakeConn) FlushSet(s *nft.Set) {
	c.rec("flush set %s %s", s.Table.Name, s.Name)
	name, table := s.Name, s.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		for _, fs := range t.sets {
			if fs.set.Name == name && !fs.set.Anonymous {
				// c.k.tables is the committed state while a batch is
				// applied to its copy.
				if ch := c.k.liveUser(table, name); ch != "" && len(fs.elems) > 0 {
					c.k.liveRefills = append(c.k.liveRefills, fmt.Sprintf("flush set %s (looked up by chain %s)", name, ch))
				}
				fs.elems, fs.deadlines = nil, nil
				return nil
			}
		}
		return errors.New("ENOENT set")
	})
}

func (c *fakeConn) FlushChain(ch *nft.Chain) {
	c.rec("flush chain %s %s", ch.Table.Name, ch.Name)
	name, table := ch.Name, ch.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		if !slices.ContainsFunc(t.chains, func(ch *nft.Chain) bool { return ch.Name == name }) {
			return errors.New("ENOENT chain")
		}
		delete(t.rules, name)
		return nil
	})
}

func (c *fakeConn) SetComments(t *nft.Table) (map[string]string, error) {
	ft := c.k.tables[t.Name]
	if ft == nil {
		return nil, errors.New("ENOENT")
	}
	out := map[string]string{}
	for _, fs := range ft.sets {
		if fs.set.Comment != "" && !fs.set.Anonymous {
			out[fs.set.Name] = fs.set.Comment
		}
	}
	return out, nil
}

// AddChain creates the chain or, like the kernel (no NLM_F_EXCL), updates
// an existing one in place; changing a base chain's hook is refused.
func (c *fakeConn) AddChain(ch *nft.Chain) *nft.Chain {
	c.rec("add chain %s %s base=%v", ch.Table.Name, ch.Name, ch.Hooknum != nil)
	cp := *ch
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[cp.Table.Name]
		if t == nil {
			return errors.New("ENOENT table")
		}
		for i, have := range t.chains {
			if have.Name != cp.Name {
				continue
			}
			if (have.Hooknum == nil) != (cp.Hooknum == nil) || (cp.Hooknum != nil && !sameHook(have, &cp)) {
				return errors.New("EEXIST/EOPNOTSUPP: chain hook change")
			}
			t.chains[i] = &cp
			return nil
		}
		t.chains = append(t.chains, &cp)
		return nil
	})
	return ch
}

func (c *fakeConn) DelChain(ch *nft.Chain) {
	c.rec("delete chain %s %s", ch.Table.Name, ch.Name)
	name, table := ch.Name, ch.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		if len(t.rules[name]) > 0 {
			return errors.New("EBUSY: chain has rules")
		}
		for _, rs := range t.rules {
			for _, r := range rs {
				if jumpsTo(r, name) {
					return errors.New("EBUSY: chain is a jump target")
				}
			}
		}
		i := slices.IndexFunc(t.chains, func(ch *nft.Chain) bool { return ch.Name == name })
		if i < 0 {
			return errors.New("ENOENT chain")
		}
		t.chains = slices.Delete(t.chains, i, i+1)
		delete(t.rules, name)
		return nil
	})
}

func (c *fakeConn) DelSet(s *nft.Set) {
	c.rec("delete set %s %s", s.Table.Name, s.Name)
	name, table := s.Name, s.Table.Name
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[table]
		if t == nil {
			return errors.New("ENOENT table")
		}
		for _, rs := range t.rules {
			for _, r := range rs {
				if usesSet(r, name) {
					return errors.New("EBUSY: set in use")
				}
			}
		}
		i := slices.IndexFunc(t.sets, func(fs *fakeSet) bool { return fs.set.Name == name && !fs.set.Anonymous })
		if i < 0 {
			return errors.New("ENOENT set")
		}
		t.sets = slices.Delete(t.sets, i, i+1)
		return nil
	})
}

// jumpsTo / usesSet: does r reference chain / named set?
func jumpsTo(r *nft.Rule, chain string) bool {
	for _, e := range r.Exprs {
		if v, ok := e.(*expr.Verdict); ok && v.Chain == chain {
			return true
		}
	}
	return false
}

func usesSet(r *nft.Rule, set string) bool {
	for _, e := range r.Exprs {
		if l, ok := e.(*expr.Lookup); ok && l.SetName == set {
			return true
		}
	}
	return false
}

func (c *fakeConn) AddRule(r *nft.Rule) *nft.Rule {
	for _, e := range r.Exprs {
		if l, ok := e.(*expr.Lookup); ok && c.pendingSets[l.SetName] {
			c.k.sameTxLookups = append(c.k.sameTxLookups, fmt.Sprintf("chain %s looks up set %s", r.Chain.Name, l.SetName))
		}
	}
	c.rec("add rule %s %s n=%d", r.Table.Name, r.Chain.Name, len(r.Exprs))
	cp := *r
	c.queue(func(ts map[string]*fakeTable) error {
		t := ts[cp.Table.Name]
		if t == nil {
			return errors.New("ENOENT table")
		}
		found := false
		for _, ch := range t.chains {
			found = found || ch.Name == cp.Chain.Name
		}
		if !found {
			return errors.New("ENOENT chain")
		}
		// Resolve anonymous lookups ("__set%d" + ID) to the kernel name, and
		// check jump targets.
		exprs := make([]expr.Any, len(cp.Exprs))
		for i, e := range cp.Exprs {
			switch e := e.(type) {
			case *expr.Lookup:
				l := *e
				for _, fs := range t.sets {
					if fs.set.ID == e.SetID && (fs.set.Anonymous || fs.set.Name == e.SetName) {
						l.SetName = fs.set.Name
					}
				}
				exprs[i] = &l
			case *expr.Verdict:
				if e.Kind == expr.VerdictJump && !slices.ContainsFunc(t.chains, func(ch *nft.Chain) bool { return ch.Name == e.Chain }) {
					return errors.New("ENOENT jump target")
				}
				exprs[i] = e
			default:
				exprs[i] = e
			}
		}
		cp.Exprs = exprs
		t.rules[cp.Chain.Name] = append(t.rules[cp.Chain.Name], &cp)
		return nil
	})
	return r
}

// collect runs the garbage collector (see gcAfter) on the committed state.
func (k *fakeKernel) collect() {
	if k.gcAfter <= 0 || k.clock == nil {
		return
	}
	now := k.now()
	for _, t := range k.tables {
		for _, fs := range t.sets {
			fs.collect(now.Add(-k.gcAfter))
		}
	}
}

// collect removes the intervals whose start element expired at or before
// cutoff, with their end element.
func (fs *fakeSet) collect(cutoff time.Time) {
	idx := make([]int, len(fs.elems))
	for i := range idx {
		idx[i] = i
	}
	// Decode order: ascending key, end before start at equal keys.
	slices.SortStableFunc(idx, func(a, b int) int {
		ea, eb := fs.elems[a], fs.elems[b]
		if c := bytes.Compare(ea.Key, eb.Key); c != 0 {
			return c
		}
		switch {
		case ea.IntervalEnd && !eb.IntervalEnd:
			return -1
		case !ea.IntervalEnd && eb.IntervalEnd:
			return 1
		}
		return 0
	})
	drop := map[int]bool{}
	open := -1
	for _, i := range idx {
		e := fs.elems[i]
		if !e.IntervalEnd {
			open = -1
			if d := fs.deadlines[i]; !d.IsZero() && !d.After(cutoff) {
				open = i
				drop[i] = true
			}
			continue
		}
		if open >= 0 {
			drop[i] = true
			open = -1
		}
	}
	if len(drop) == 0 {
		return
	}
	var elems []nft.SetElement
	var deadlines []time.Time
	for i := range fs.elems {
		if !drop[i] {
			elems = append(elems, fs.elems[i])
			deadlines = append(deadlines, fs.deadlines[i])
		}
	}
	fs.elems, fs.deadlines = elems, deadlines
}

func (c *fakeConn) Flush() error {
	c.rec("flush")
	c.k.collect()
	pending := c.pending
	c.pending, c.pendingSets = nil, nil
	defer func() { c.pendingTimeoutSet = false }()
	if c.k.beforeFlush != nil {
		c.k.beforeFlush()
	}
	if c.k.failFlush != nil {
		return c.k.failFlush
	}
	if c.k.rejectTimeouts && c.pendingTimeoutSet {
		c.pendingTimeoutSet = false
		return fmt.Errorf("conn.Receive: %w", unix.EOPNOTSUPP)
	}
	// Transaction: apply to a deep copy, commit only on success.
	work := map[string]*fakeTable{}
	for n, t := range c.k.tables {
		work[n] = t.clone()
	}
	c.k.txDeleted, c.k.txReadded, c.k.txAdded = map[string]map[string]bool{}, map[string]map[string]bool{}, map[string]map[string]bool{}
	for _, f := range pending {
		if err := f(work); err != nil {
			return err
		}
	}
	// A delta to a live set that deletes and adds intervals sharing an
	// address (spec D22).
	for tn, t := range c.k.tables {
		for _, fs := range t.sets {
			name := fs.set.Name
			if fs.set.Anonymous || len(c.k.txDeleted[name]) == 0 || len(c.k.txAdded[name]) == 0 {
				continue
			}
			ch := c.k.liveUser(tn, name)
			wt := work[tn]
			if ch == "" || wt == nil {
				continue
			}
			i := slices.IndexFunc(wt.sets, func(w *fakeSet) bool { return w.set.Name == name && !w.set.Anonymous })
			if i < 0 {
				continue
			}
			kl := int(fs.set.KeyType.Bytes)
			pre, err1 := decodeIntervals(fs.elems, kl)
			post, err2 := decodeIntervals(wt.sets[i].elems, kl)
			if err1 != nil || err2 != nil {
				continue // the commit check reports it
			}
			pick := func(rs []keyRange, keys map[string]bool) []keyRange {
				var out []keyRange
				for _, r := range rs {
					if keys[keyOf(nft.SetElement{Key: r.first})] {
						out = append(out, r)
					}
				}
				return out
			}
			// Both lists are sorted by start and free of overlaps among
			// themselves: a merge scan finds every overlapping pair.
			del, add := pick(pre.ranges, c.k.txDeleted[name]), pick(post.ranges, c.k.txAdded[name])
			for i, j := 0, 0; i < len(del) && j < len(add); {
				d, a := del[i], add[j]
				if bytes.Compare(d.last, a.first) >= 0 && bytes.Compare(a.last, d.first) >= 0 {
					c.k.liveRefills = append(c.k.liveRefills, fmt.Sprintf("set %s (looked up by chain %s): interval %x-%x deleted and overlapping %x-%x added in one transaction (D22)",
						name, ch, d.first, d.last, a.first, a.last))
				}
				if bytes.Compare(d.last, a.last) < 0 {
					i++
				} else {
					j++
				}
			}
		}
	}
	// All elements of a live set (more than one interval) deleted and
	// added back: a flush and refill in all but name.
	for tn, t := range c.k.tables {
		for _, fs := range t.sets {
			name := fs.set.Name
			if fs.set.Anonymous || len(fs.elems) < 4 || len(c.k.txReadded[name]) == 0 {
				continue
			}
			ch := c.k.liveUser(tn, name)
			if ch == "" {
				continue
			}
			all := true
			for _, e := range fs.elems {
				all = all && c.k.txReadded[name][keyOf(e)]
			}
			if all {
				c.k.liveRefills = append(c.k.liveRefills, fmt.Sprintf("all %d elements of set %s deleted and re-added (looked up by chain %s)", len(fs.elems), name, ch))
			}
		}
	}
	for _, t := range work {
		for _, fs := range t.sets {
			if err := fs.check(); err != nil {
				return err
			}
		}
	}
	c.k.tables = work
	c.k.gen++
	return nil
}

func (t *fakeTable) clone() *fakeTable {
	out := &fakeTable{chains: slices.Clone(t.chains), rules: map[string][]*nft.Rule{}}
	for _, fs := range t.sets {
		out.sets = append(out.sets, &fakeSet{set: fs.set, elems: slices.Clone(fs.elems), deadlines: slices.Clone(fs.deadlines)})
	}
	for n, rs := range t.rules {
		out.rules[n] = slices.Clone(rs)
	}
	return out
}

func (c *fakeConn) RulesetGen() (uint32, error) {
	if c.k.onRulesetGen != nil {
		c.k.onRulesetGen()
	}
	return c.k.gen, nil
}

func (c *fakeConn) ListTablesOfFamily(f nft.TableFamily) ([]*nft.Table, error) {
	if c.k.failList != nil {
		return nil, c.k.failList
	}
	var out []*nft.Table
	for n := range c.k.tables {
		out = append(out, &nft.Table{Name: n, Family: nft.TableFamilyINet})
	}
	return out, nil
}

func (c *fakeConn) ListChainsOfTableFamily(nft.TableFamily) ([]*nft.Chain, error) {
	var out []*nft.Chain
	for n, t := range c.k.tables {
		for _, ch := range t.chains {
			cp := *ch
			cp.Table = &nft.Table{Name: n, Family: nft.TableFamilyINet}
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (c *fakeConn) GetSets(t *nft.Table) ([]*nft.Set, error) {
	c.k.reads++
	ft := c.k.tables[t.Name]
	if ft == nil {
		return nil, errors.New("ENOENT")
	}
	var out []*nft.Set
	for _, fs := range ft.sets {
		s := fs.set
		out = append(out, &s)
	}
	return out, nil
}

func (c *fakeConn) GetSetElements(s *nft.Set) ([]nft.SetElement, error) {
	c.k.collect()
	ft := c.k.tables[s.Table.Name]
	if ft == nil {
		return nil, errors.New("ENOENT")
	}
	c.k.reads++
	for _, fs := range ft.sets {
		if fs.set.Name == s.Name {
			var out []nft.SetElement
			now := c.k.now()
			for i, e := range fs.elems {
				if d := fs.deadlines[i]; !d.IsZero() {
					if c.k.clock != nil {
						e.Expires = d.Sub(now)
						if e.Expires <= 0 {
							continue // expired (the kernel skips them in dumps)
						}
					} else {
						e.Expires = e.Timeout
					}
				}
				out = append(out, e)
			}
			// The kernel dumps rbtree sets in descending order.
			slices.Reverse(out)
			return out, nil
		}
	}
	return nil, errors.New("ENOENT set")
}

func (c *fakeConn) GetRules(t *nft.Table, ch *nft.Chain) ([]*nft.Rule, error) {
	ft := c.k.tables[t.Name]
	if ft == nil {
		return nil, errors.New("ENOENT")
	}
	return ft.rules[ch.Name], nil
}

func (c *fakeConn) CloseLasting() error { return nil }
