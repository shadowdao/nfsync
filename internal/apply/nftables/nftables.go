// Package nftables is the netlink nftables backend (spec decision D2): an
// apply.Applier that makes the kernel enforce an ir.Ruleset using
// github.com/google/nftables, without the nft userspace tool.
//
// # Apply
//
// Every Apply is ONE netlink batch, which the kernel commits as one
// transaction (all or nothing):
//
//	add table inet <t>        create-or-noop, so the delete below is always valid
//	delete table inet <t>     drops the old chains, rules and sets
//	add table inet <t>        the new contents:
//	  sets (flags interval, explicit size), elements in chunks
//	  chains (base chains with hook/priority/policy), the marker chain
//	  rules, each preceded by its anonymous sets
//
// No other table is ever named in a batch. If anything in the batch fails,
// the kernel aborts the whole transaction and the previous table stays as it
// was (integration test: TestApplyAtomicOnKernelError).
//
// # Element-only updates
//
// When the kernel's table differs from the new ruleset only in set elements
// (spec decisions D6, D17), Apply sends a smaller batch instead, again one
// transaction:
//
//	for each set whose elements changed, either its delta (D17):
//	  delete element inet <t> <set> { intervals that disappear }   in chunks
//	  add element inet <t> <set> { intervals that are new }        in chunks
//	or, for large changes and whenever the delta is uncertain (D6):
//	  flush set inet <t> <set>
//	  add element inet <t> <set> { ... }   in chunks
//	flush chain inet <t> nfsync_meta
//	add rule inet <t> nfsync_meta return comment "nfsync-gen:<fingerprint>"
//
// Readers never see a set empty or half-filled, rule counters and handles
// survive, and unchanged sets and unchanged intervals are not touched. How
// Apply decides is documented at Apply, planElements and in delta.go: after
// a successful apply, the next one is planned against the remembered
// ruleset when the kernel's marker still matches it (no table read-back).
// LastApplyMode / LastApplyStats report what happened, and
// Options.DisableElementSync forces full replaces.
//
// # Expiring elements
//
// Set elements with an expiry (ir.Set.Expires, from list entries with
// `# expires=...`) are written with a per-element timeout, in sets created
// with the timeout flag (NFT_SET_TIMEOUT, no default timeout), so the
// kernel removes them on time even when the agent is not running. Like nft,
// only an interval's start element carries the timeout. The interval
// (rbtree) set backend supports timeouts since Linux 4.18 (the minimum,
// D1); there, expired elements are removed by the set's garbage collector
// (about once a second) rather than skipped by lookups, so an element can
// match for up to a second past its expiry. Should a kernel reject the
// timeout flag (EOPNOTSUPP), Apply falls back to writing the elements
// without timeouts and relies on the agent dropping them (see Apply).
//
// # Generation marker
//
// Apply stores a generation marker in the table: a regular chain named
// MetaChain ("nfsync_meta") that nothing jumps to, holding one rule
// `return comment "nfsync-gen:<fingerprint>"`, where the fingerprint is
// Fingerprint(rs), a content hash of the applied IR. A table-level comment
// would be nicer but needs NFTA_TABLE_USERDATA (kernel 5.13, newer than the
// 4.18 minimum) and is not supported by google/nftables v0.3.0; rule
// userdata works on every supported kernel and is read back by the library.
// Generation reads only the table list, the chain list and that one rule,
// which makes it cheap enough for the periodic drift check (D9): if the
// table is gone (e.g. `nft flush ruleset`) or was replaced, the marker no
// longer equals the fingerprint of the last applied ruleset. Deeper drift
// (someone editing rules inside the table) needs Current, compared with
// Normalize(desired).
//
// # Text parity
//
// For each IR match the expressions are what nft generates for the text
// form printed by render.RuleText, in the same statement order (see
// compiler.rule), so `nft list table` looks the same however the table was
// loaded. One deliberate exception: Match.IIF is compiled to
// `iifname "<name>"` (name match, works for interfaces that do not exist
// yet), whereas render.RuleText prints `iif "<name>"` (ifindex resolved at
// load time).
package nftables

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/userdata"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/apply"
	"github.com/shadowdao/nfsync/internal/ir"
)

const (
	// MetaChain is the regular chain holding the generation marker rule.
	// Validate rejects rulesets that define a chain with this name.
	MetaChain = "nfsync_meta"
	// DefaultTable is the table nfsync owns unless configured otherwise.
	DefaultTable = "nfsync"
	// UnrecognizedVerdict marks a rule read back by Current whose
	// expressions are not a pattern this package emits (the table was
	// modified by something else). It never equals a desired rule, so such
	// a rule always shows up as drift.
	UnrecognizedVerdict ir.Verdict = "unrecognized"

	markerPrefix = "nfsync-gen:"
	// defaultElementsPerMessage keeps one NEWSETELEM message's nested
	// element list well below the 64 KiB netlink attribute limit (an IPv6
	// interval element is at most ~40 bytes encoded).
	defaultElementsPerMessage = 1024
)

// Conn is the subset of *github.com/google/nftables.Conn the applier uses.
// Unit tests inject a fake; *nft.Conn satisfies it.
type Conn interface {
	AddTable(*nft.Table) *nft.Table
	DelTable(*nft.Table)
	DelSet(*nft.Set)
	DelChain(*nft.Chain)
	AddSet(*nft.Set, []nft.SetElement) error
	SetAddElements(*nft.Set, []nft.SetElement) error
	SetDeleteElements(*nft.Set, []nft.SetElement) error
	FlushSet(*nft.Set)
	AddChain(*nft.Chain) *nft.Chain
	FlushChain(*nft.Chain)
	AddRule(*nft.Rule) *nft.Rule
	Flush() error
	ListTablesOfFamily(nft.TableFamily) ([]*nft.Table, error)
	ListChainsOfTableFamily(nft.TableFamily) ([]*nft.Chain, error)
	GetSets(*nft.Table) ([]*nft.Set, error)
	GetSetElements(*nft.Set) ([]nft.SetElement, error)
	GetRules(*nft.Table, *nft.Chain) ([]*nft.Rule, error)
	CloseLasting() error
	// RulesetGen returns the kernel's nftables ruleset generation ID
	// (NFT_MSG_GETGEN), which changes on every committed transaction (in
	// any table), after waiting for a transaction being committed right now
	// to finish. Readers use it to get a consistent snapshot across several
	// dumps.
	RulesetGen() (uint32, error)
	// SetComments returns the comments (NFTNL_UDATA_SET_COMMENT userdata) of
	// the named sets of table t, by set name; sets without a comment are
	// absent. google/nftables v0.3.0 does not read set comments back.
	SetComments(t *nft.Table) (map[string]string, error)
}

// DialFunc opens a Conn. batchBytes is an estimate of the largest netlink
// batch that will be sent (0 for read-only use); the default dialer sizes
// the socket buffers from it.
type DialFunc func(batchBytes int) (Conn, error)

// Options configure an Applier. The zero value is usable: table "nfsync",
// current network namespace, nft -c skipped (no TextRenderer).
type Options struct {
	// Table is the inet table the applier owns. Apply and Validate refuse a
	// Ruleset for any other table. Default DefaultTable.
	Table string
	// NetNSFd, if non-zero, is an fd of the network namespace to operate in
	// (default: the caller's). Ignored when Dial is set.
	NetNSFd int
	// Dial overrides how netlink connections are opened (tests).
	Dial DialFunc
	// TextRenderer prints a Ruleset as an `nft -f` script (render.Text).
	// When set and the nft binary is available, Validate also runs
	// `nft -c -f -` on it. Nil skips the nft -c step.
	TextRenderer func(*ir.Ruleset) string
	// NftPath is the nft binary for the nft -c step; default: "nft" looked
	// up on PATH (skipped silently when absent).
	NftPath string
	// ElementsPerMessage is the number of set elements per netlink message.
	// Default 1024.
	ElementsPerMessage int
	// DisableElementSync makes every Apply a full table replace, even when
	// only set elements changed (debugging; see Apply).
	DisableElementSync bool
	// KernelRelease is the kernel release (as `uname -r` prints it) the
	// applier assumes when choosing how to update sets a rule references;
	// default: the running kernel's. Below 5.0 element deltas are not used
	// on such sets (spec decision D21, delta.go). Tests set it to exercise
	// either policy; it is not a configuration setting.
	KernelRelease string
	// ElementSyncMaxChangePercent: when an element-only update would write
	// at least this percentage of all set elements (prefixes) of the
	// desired ruleset, Apply does a full replace instead (it resets rule
	// counters; ApplyStats.Reason says "most elements changed (..%)").
	// What counts as written is ApplyStats.ElementsWritten of the planned
	// element update: the delta's intervals for a set updated by delta,
	// every prefix of a set that must be rebuilt (delta.go).
	// Rulesets with at most ElementSyncFallbackFloor elements are never
	// switched. 0 means the default, 100: off. Since a full replace updates
	// existing sets by delta like the element path and also re-adds every
	// rule (replace.go), it is never cheaper; the option remains for tests
	// and experiments.
	ElementSyncMaxChangePercent int
	// Now returns the current time; default time.Now (tests inject a
	// clock). Expiring set elements (ir.Set.Expires) are dropped and given
	// per-element timeouts relative to it.
	Now func() time.Time
}

const (
	// DefaultElementSyncMaxChangePercent is the default for
	// Options.ElementSyncMaxChangePercent.
	DefaultElementSyncMaxChangePercent = 100
	// ElementSyncFallbackFloor: rulesets with at most this many set
	// elements always take the element path when it applies.
	ElementSyncFallbackFloor = 1000
)

// Applier implements apply.Applier over netlink. It is safe for concurrent
// use; applies are serialized.
type Applier struct {
	opts  Options
	mu    sync.Mutex
	last  string
	stats ApplyStats
	// mem is the last ruleset this Applier applied successfully, for
	// planning element updates without reading the table back (see
	// planElements). Nil before the first apply and after a failed one.
	mem *memState
	// noKernelTimeouts is set once the kernel rejected per-element timeouts
	// (EOPNOTSUPP): expiring elements are then written as permanent ones
	// and removed by the agent when it re-renders (see Apply).
	noKernelTimeouts bool
	// deltaSafe: element deltas may be written to sets a rule references
	// (kernel 5.0 or later, see deltaPolicy); otherwise changed sets are
	// rebuilt staged. Fixed at New.
	deltaSafe bool
}

var _ apply.Applier = (*Applier)(nil)

// New returns an Applier. It fails only if the table name is not a valid
// nft identifier. It does not open a netlink connection.
func New(opts Options) (*Applier, error) {
	if opts.Table == "" {
		opts.Table = DefaultTable
	}
	if len(opts.Table) > maxNameLen || !identRE.MatchString(opts.Table) {
		return nil, fmt.Errorf("nftables: invalid table name %q", opts.Table)
	}
	if opts.ElementsPerMessage <= 0 {
		opts.ElementsPerMessage = defaultElementsPerMessage
	}
	if opts.ElementSyncMaxChangePercent <= 0 {
		opts.ElementSyncMaxChangePercent = DefaultElementSyncMaxChangePercent
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Dial == nil {
		ns := opts.NetNSFd
		opts.Dial = func(n int) (Conn, error) { return DialNetlink(ns, n) }
	}
	if opts.KernelRelease == "" {
		opts.KernelRelease = kernelRelease()
	}
	return &Applier{opts: opts, deltaSafe: deltaPolicy(opts.KernelRelease)}, nil
}

// Table returns the name of the owned table.
func (a *Applier) Table() string { return a.opts.Table }

// LastGeneration returns the fingerprint of the last ruleset this Applier
// applied successfully ("" if none in this process).
func (a *Applier) LastGeneration() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last
}

// Fingerprint is the generation marker value for rs: the first 128 bits of
// the SHA-256 of its JSON encoding, hex. Equal rulesets give equal
// fingerprints across processes and hosts.
func Fingerprint(rs *ir.Ruleset) string {
	b, err := json.Marshal(rs)
	if err != nil { // cannot happen for ir types
		panic(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// Validate checks rs without changing kernel state: structure (names, set
// families and elements, set references and their family, jump targets and
// loops, a base chain present), that it compiles, and, if a TextRenderer is
// configured and nft is installed, `nft -c -f -` (needs CAP_NET_ADMIN).
//
// If nft -c rejects a ruleset with per-element timeouts but accepts it
// without them, the kernel does not support timeouts in interval sets:
// Validate succeeds and Apply writes expiring elements as permanent ones
// from then on (see Apply).
func (a *Applier) Validate(ctx context.Context, rs *ir.Ruleset) error {
	if err := a.checkTable(rs); err != nil {
		return err
	}
	if err := checkStructure(rs); err != nil {
		return fmt.Errorf("nftables: invalid ruleset: %w", err)
	}
	now := a.opts.Now()
	if _, err := compile(ir.Unexpired(rs, now), "", now); err != nil {
		return fmt.Errorf("nftables: invalid ruleset: %w", err)
	}
	if a.opts.TextRenderer == nil {
		return nil
	}
	path := a.opts.NftPath
	if path == "" {
		p, err := exec.LookPath("nft")
		if err != nil {
			return nil // nft not installed: netlink-only host
		}
		path = p
	}
	a.mu.Lock()
	strip := a.noKernelTimeouts
	a.mu.Unlock()
	if strip {
		rs = stripTimeouts(rs)
	}
	err := nftCheck(ctx, path, rs.Table, a.opts.TextRenderer(rs))
	if err != nil && hasTimeouts(rs) {
		if nftCheck(ctx, path, rs.Table, a.opts.TextRenderer(stripTimeouts(rs))) == nil {
			a.mu.Lock()
			a.noKernelTimeouts = true
			a.mu.Unlock()
			return nil
		}
	}
	return err
}

// hasTimeouts reports whether any set of rs has expiring elements.
func hasTimeouts(rs *ir.Ruleset) bool {
	return slices.ContainsFunc(rs.Sets, func(s ir.Set) bool { return s.HasTimeouts() })
}

// stripTimeouts returns rs with all element expiries removed (the elements
// stay, permanent). Sets are copied; elements are shared.
func stripTimeouts(rs *ir.Ruleset) *ir.Ruleset {
	if !hasTimeouts(rs) {
		return rs
	}
	out := *rs
	out.Sets = slices.Clone(rs.Sets)
	for i := range out.Sets {
		out.Sets[i].Expires = nil
	}
	return &out
}

func (a *Applier) checkTable(rs *ir.Ruleset) error {
	if rs == nil {
		return errors.New("nftables: nil ruleset")
	}
	if rs.Table != a.opts.Table {
		return fmt.Errorf("nftables: ruleset is for table %q, applier owns %q", rs.Table, a.opts.Table)
	}
	return nil
}

// Apply makes the owned table enforce rs, atomically, in one netlink batch.
// It does not call Validate (callers do; the kernel rejects what is
// structurally wrong, atomically).
//
// Apply picks one of three paths (spec decision D6; LastApplyMode reports
// which one ran):
//
//   - ModeNoop: the kernel's table already equals rs and carries its
//     generation marker. Nothing is written.
//   - ModeElements: the kernel's table differs from rs only in set elements
//     (or only in the marker). One batch writes each set whose elements
//     differ, as a delta (delta.go; never flush and refill, D19), and rewrites
//     the marker; nothing else is touched, so rule counters and handles
//     survive.
//   - ModeFull: anything else, and whenever the comparison is uncertain
//     (table missing, read error, unrecognized rule, a set with flags this
//     package does not create, Options.DisableElementSync), or when the
//     element update would rewrite most of the data
//     (Options.ElementSyncMaxChangePercent). The whole table is replaced
//     (see the package documentation).
//
// See planElements for how the path is chosen.
//
// Expiring elements (ir.Set.Expires): elements whose expiry is at or before
// Options.Now() are dropped first (ir.Unexpired), and the generation marker
// is the Fingerprint of the result. The others are written with a
// per-element timeout, so the kernel removes them on time by itself. If the
// kernel rejects that with EOPNOTSUPP (an interval set backend without
// timeout support), Apply retries once without timeouts, and from then on
// writes expiring elements as permanent ones for the lifetime of the
// Applier: the agent then removes them when it re-renders after they expire
// (ApplyStats.Reason says so).
func (a *Applier) Apply(ctx context.Context, rs *ir.Ruleset) error {
	if err := a.checkTable(rs); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	now := a.opts.Now()
	in := ir.Unexpired(rs, now)
	if a.noKernelTimeouts {
		in = stripTimeouts(in)
	}
	st, gen, err := a.applyPrepared(ctx, in, now)
	if err != nil && hasTimeouts(in) && errors.Is(err, unix.EOPNOTSUPP) {
		stripped := stripTimeouts(in)
		if st2, gen2, err2 := a.applyPrepared(ctx, stripped, now); err2 == nil {
			a.noKernelTimeouts = true
			st2.Reason = strings.TrimPrefix(st2.Reason+"; ", "; ") +
				"kernel does not support per-element timeouts in interval sets (" + err.Error() + "): expiring elements are removed by the agent only"
			st, gen, err, in = st2, gen2, nil, stripped
		}
	}
	if err != nil {
		a.mem = nil // the kernel state is unchanged, but be conservative
		return err
	}
	st.Duration = time.Since(start)
	prev := a.mem
	a.mem = newMemState(in, gen)
	a.mem.carryGarbage(prev, st, st.suspect, now)
	a.stats, a.last = st, gen
	return nil
}

// ForgetState drops what the Applier remembers about the last ruleset it
// applied, so the next Apply plans from the kernel's table (Current) rather
// than from memory. Callers that found the table modified behind the
// marker's back (drift detection) call it before re-applying.
func (a *Applier) ForgetState() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.mem = nil
}

// applyPrepared applies rs, which has no expired elements, via the element
// path when possible, otherwise as a full replace. It returns the stats
// (without Duration) and the generation written.
func (a *Applier) applyPrepared(ctx context.Context, rs *ir.Ruleset, now time.Time) (ApplyStats, string, error) {
	gen := Fingerprint(rs)
	p, err := compile(rs, gen, now)
	if err != nil {
		return ApplyStats{}, "", fmt.Errorf("nftables: %w", err)
	}
	var fb fallback
	var readTime time.Duration
	var planned string
	if !a.opts.DisableElementSync {
		st, done, f, err := a.applyElements(ctx, rs, p, gen, now)
		readTime, planned = st.ReadDuration, st.Planned
		if err != nil {
			return ApplyStats{}, "", err
		}
		if done {
			return st, gen, nil
		}
		fb = f
	} else {
		// Still read the table state, so the replace can update the sets
		// it keeps by delta rather than rebuild them (D19).
		fb.reason = "element sync disabled (Options.DisableElementSync)"
		t0 := time.Now()
		if pl, err := a.planElements(rs, p, gen, now); err == nil {
			fb.obs, fb.suspect, planned = pl.obs, pl.suspect, pl.source
		}
		readTime = time.Since(t0)
	}

	c, err := a.opts.Dial(p.estimateBytes())
	if err != nil {
		return ApplyStats{}, "", fmt.Errorf("nftables: netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	rst, err := a.fullReplace(c, rs, gen, now, fb.obs, fb.rebuild)
	if err != nil {
		return ApplyStats{}, "", err
	}
	st := ApplyStats{Mode: ModeFull, Reason: fb.reason, Planned: planned, ReadDuration: readTime,
		Transactions: rst.transactions, SetsChanged: len(rst.changed), ChangedSets: rst.changed,
		ElementsWritten: rst.written, ElementsDeleted: rst.deleted, RebuiltSets: rst.rebuilt,
		suspect: fb.suspect, fresh: rst.fresh}
	if rst.retried != "" {
		st.Reason += "; restarted rebuilding every kept set (" + rst.retried + ")"
	}
	return st, gen, nil
}

// ApplyError is returned when the kernel rejects a batch. The kernel
// aborted the whole transaction, so the previous table is unchanged.
type ApplyError struct {
	Table string
	Err   error // as returned by the netlink library (possibly joined)
}

func (e *ApplyError) Error() string {
	// The library joins one error per failed message, often repeating the
	// same errno; print each distinct line once.
	var lines []string
	for _, l := range strings.Split(e.Err.Error(), "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "conn.Receive: ")); l != "" && !slices.Contains(lines, l) {
			lines = append(lines, l)
		}
	}
	return fmt.Sprintf("nftables: kernel rejected table inet %s (transaction rolled back, previous table unchanged): %s",
		e.Table, strings.Join(lines, "; "))
}

func (e *ApplyError) Unwrap() error { return e.Err }

// enqueueChainsAndRules adds the program's chains and rules (with their
// anonymous sets) to c's pending batch. The named sets the rules reference
// must already exist in the kernel (see replace.go).
func (p *program) enqueueChainsAndRules(c Conn) error {
	for _, ch := range p.chains {
		c.AddChain(ch)
	}
	for _, r := range p.rules {
		for _, an := range r.anon {
			if err := c.AddSet(an.set, an.elems); err != nil {
				return fmt.Errorf("anonymous set in chain %q: %w", r.chain, err)
			}
		}
		c.AddRule(&nft.Rule{
			Table:    p.table,
			Chain:    &nft.Chain{Name: r.chain, Table: p.table},
			Exprs:    r.exprs,
			UserData: r.userData,
		})
	}
	return nil
}

// estimateBytes over-estimates the encoded batch size.
func (p *program) estimateBytes() int {
	n := 64 << 10
	for i := range p.sets {
		s := &p.sets[i]
		n += 256 + s.elementCount()*(int(s.set.KeyType.Bytes)+32)
	}
	for _, r := range p.rules {
		n += 1024 + len(r.exprs)*128
		for _, an := range r.anon {
			n += 256 + len(an.elems)*40
		}
	}
	return n
}

// DialNetlink opens a lasting nftables netlink connection in the network
// namespace netnsFd (0 = current) with socket buffers large enough for a
// batch of batchBytes. Larger-than-default buffers use SO_SNDBUFFORCE /
// SO_RCVBUFFORCE (CAP_NET_ADMIN), like nft does, falling back to the
// sysctl-capped SO_SNDBUF / SO_RCVBUF.
func DialNetlink(netnsFd, batchBytes int) (Conn, error) {
	opts := []nft.ConnOption{nft.AsLasting(), nft.WithSockOptions(func(c *netlink.Conn) error {
		// Best effort: extended acks carry the kernel's error message.
		_ = c.SetOption(netlink.ExtendedAcknowledge, true)
		if batchBytes <= 0 {
			return nil
		}
		rc, err := c.SyscallConn()
		if err != nil {
			return err
		}
		var serr error
		err = rc.Control(func(fd uintptr) {
			set := func(force, plain, n int) error {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, force, n); e == nil {
					return nil
				}
				return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, plain, n)
			}
			serr = errors.Join(
				set(unix.SO_SNDBUFFORCE, unix.SO_SNDBUF, batchBytes),
				set(unix.SO_RCVBUFFORCE, unix.SO_RCVBUF, max(batchBytes, 4<<20)),
			)
		})
		return errors.Join(err, serr)
	})}
	if netnsFd != 0 {
		opts = append(opts, nft.WithNetNSFd(netnsFd))
	}
	c, err := nft.New(opts...)
	if err != nil {
		return nil, err
	}
	return &netlinkConn{Conn: c, netns: netnsFd}, nil
}

// netlinkConn adds RulesetGen to *nft.Conn (google/nftables v0.3.0 has no
// NFT_MSG_GETGEN request).
type netlinkConn struct {
	*nft.Conn
	netns int
}

// RulesetGen reads the ruleset generation ID (NFT_MSG_GETGEN) between two
// commit barriers. A commit barrier returns only after a transaction being
// committed concurrently has finished; see commitBarrier. The generation
// ID alone does not bracket dumps reliably, and where a commit bumps it
// differs between kernels, hence one barrier on each side:
//
//   - Mainline (since about 6.2) applies set element updates
//     (nft_set_commit_update, e.g. of a flush set) before it bumps the
//     generation, so a dump can see elements disappear while NFTA_GEN_ID
//     still has the old value. The barrier before the read makes a read
//     taken after a dump wait for such a commit, and see its bump.
//   - 4.18 (EL8) and 6.1 bump the generation first and then apply the
//     transaction. A read taken while a commit is in progress already has
//     the new value; the barrier after it makes the dumps that follow wait
//     until that commit is complete.
//
// So RulesetGen is correct both before and after a set of dumps on every
// kernel, and for the check right before an element batch is sent.
func (c *netlinkConn) RulesetGen() (uint32, error) {
	if err := c.commitBarrier(); err != nil {
		return 0, fmt.Errorf("commit barrier: %w", err)
	}
	nl, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: c.netns})
	if err != nil {
		return 0, err
	}
	g, err := getGen(nl)
	nl.Close()
	if err != nil {
		return 0, err
	}
	if err := c.commitBarrier(); err != nil {
		return 0, fmt.Errorf("commit barrier: %w", err)
	}
	return g, nil
}

// nfnlBatchGenID is NFNL_BATCH_GENID (enum nfnl_batch_attributes), the
// batch-begin attribute carrying the ruleset generation a batch is meant
// for; golang.org/x/sys does not define it.
const nfnlBatchGenID = 1

// barrierGenID is the generation the barrier batch claims to be for. It
// must differ from the kernel's: base_seq starts at 1 in every network
// namespace and goes up by one per commit, so it would take about 2^32
// commits to get here. (Were it ever equal, the batch would be an empty
// transaction: a no-op on current kernels, a generation bump on 4.18, which
// makes a concurrent read retry.)
const barrierGenID = 0xfffffffe

// commitBarrier waits until no nftables transaction is being committed: it
// sends a batch (BEGIN, END) whose BEGIN carries a generation ID that does
// not match the kernel's (NFNL_BATCH_GENID). nfnetlink takes the commit
// lock (the nfnl subsystem lock on 4.18, the commit mutex since), which a
// committing transaction holds until it is done, and then rejects the batch
// with ERESTART before looking at any of its messages: nothing is
// committed or aborted, and the generation does not change on any kernel.
// This is the check `nft` relies on for its own batches. (An empty batch
// would not do: kernels before about 5.x, 4.18 included, run a full commit
// for it and bump the generation, so readers never see a stable one, spec
// D20; a batch made to fail inside would run the abort path, which waits
// for an RCU grace period: ~6 ms on 4.18/amd64, ~40 ms on 4.18/arm64.)
// The kernel processes netlink input synchronously, so the barrier is done
// when the send returns. The batch is sent on a socket of its own, which is
// closed to discard the ERESTART report.
func (c *netlinkConn) commitBarrier() error {
	nl, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: c.netns})
	if err != nil {
		return err
	}
	defer nl.Close()
	genID, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: nfnlBatchGenID, Data: binary.BigEndian.AppendUint32(nil, barrierGenID)},
	})
	if err != nil {
		return err
	}
	batchHdr := []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, unix.NFNL_SUBSYS_NFTABLES} // nfgenmsg, res_id big endian
	_, err = nl.SendMessages([]netlink.Message{
		{Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_MSG_BATCH_BEGIN), Flags: netlink.Request}, Data: append(slices.Clip(batchHdr), genID...)},
		{Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_MSG_BATCH_END), Flags: netlink.Request}, Data: batchHdr},
	})
	return err
}

// getGen reads the ruleset generation ID (NFT_MSG_GETGEN) on nl, without
// a barrier.
func getGen(nl *netlink.Conn) (uint32, error) {
	msgs, err := nl.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETGEN),
			Flags: netlink.Request,
		},
		Data: []byte{unix.AF_UNSPEC, unix.NFNETLINK_V0, 0, 0}, // nfgenmsg
	})
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		if len(m.Data) < 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			return 0, err
		}
		ad.ByteOrder = binary.BigEndian
		for ad.Next() {
			if ad.Type() == unix.NFTA_GEN_ID {
				return ad.Uint32(), nil
			}
		}
		if err := ad.Err(); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("no generation ID in NFT_MSG_NEWGEN reply")
}

func (c *netlinkConn) SetComments(t *nft.Table) (map[string]string, error) {
	nl, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: c.netns})
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_TABLE, Data: []byte(t.Name + "\x00")},
	})
	if err != nil {
		return nil, err
	}
	msgs, err := nl.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETSET),
			Flags: netlink.Request | netlink.Dump,
		},
		Data: append([]byte{byte(t.Family), unix.NFNETLINK_V0, 0, 0}, attrs...),
	})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, m := range msgs {
		if len(m.Data) < 4 {
			continue
		}
		ad, err := netlink.NewAttributeDecoder(m.Data[4:])
		if err != nil {
			return nil, err
		}
		ad.ByteOrder = binary.BigEndian
		var name, comment string
		for ad.Next() {
			switch ad.Type() {
			case unix.NFTA_SET_NAME:
				name = ad.String()
			case unix.NFTA_SET_USERDATA:
				comment, _ = userdata.GetString(ad.Bytes(), userdata.NFTNL_UDATA_SET_COMMENT)
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		if name != "" && comment != "" {
			out[name] = comment
		}
	}
	return out, nil
}

// snapshotRetries bounds how often a multi-dump read is retried when a
// transaction commits in the middle of it.
const snapshotRetries = 20

// snapshot runs read until the ruleset generation is the same before and
// after it, so the dumps it makes describe one committed state.
func snapshot[T any](c Conn, read func() (T, error)) (T, error) {
	v, _, err := snapshotGen(c, read)
	return v, err
}

// snapshotGen is snapshot that also returns the ruleset generation the
// result describes.
func snapshotGen[T any](c Conn, read func() (T, error)) (T, uint32, error) {
	var zero T
	for range snapshotRetries {
		before, err := c.RulesetGen()
		if err != nil {
			return zero, 0, fmt.Errorf("nftables: ruleset generation: %w", err)
		}
		v, err := read()
		after, gerr := c.RulesetGen()
		if gerr != nil {
			return zero, 0, fmt.Errorf("nftables: ruleset generation: %w", gerr)
		}
		if before == after {
			return v, before, err
		}
	}
	return zero, 0, ErrRulesetChanging
}

// ErrRulesetChanging is returned by Current and Generation when nftables
// transactions (by anyone, in any table) kept committing while reading, so
// no consistent snapshot was obtained. Retry later.
var ErrRulesetChanging = errors.New("nftables: ruleset kept changing while reading it")

// findTable returns the owned table, or nil if it does not exist.
func findTable(c Conn, name string) (*nft.Table, error) {
	ts, err := c.ListTablesOfFamily(nft.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range ts {
		if t.Name == name {
			return &nft.Table{Name: t.Name, Family: nft.TableFamilyINet}, nil
		}
	}
	return nil, nil
}

// tableChains lists the chains of table t, in kernel (creation) order.
func tableChains(c Conn, t *nft.Table) ([]*nft.Chain, error) {
	all, err := c.ListChainsOfTableFamily(nft.TableFamilyINet)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	var out []*nft.Chain
	for _, ch := range all {
		if ch.Table != nil && ch.Table.Name == t.Name {
			ch.Table = t
			out = append(out, ch)
		}
	}
	return out, nil
}

// Generation returns the generation marker stored in the owned table (the
// Fingerprint of the ruleset applied last), or "" if the table or the marker
// does not exist. Cheap: three small netlink dumps, bracketed by ruleset
// generation reads and retried if a transaction committed in between.
func (a *Applier) Generation(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Never during this Applier's own Apply: a staged set rebuild (D16)
	// commits intermediate states (spec D22).
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.opts.Dial(0)
	if err != nil {
		return "", fmt.Errorf("nftables: netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	return snapshot(c, func() (string, error) { return a.readGeneration(c) })
}

func (a *Applier) readGeneration(c Conn) (string, error) {
	t, err := findTable(c, a.opts.Table)
	if err != nil || t == nil {
		return "", err
	}
	chains, err := tableChains(c, t)
	if err != nil {
		return "", err
	}
	for _, ch := range chains {
		if ch.Name != MetaChain {
			continue
		}
		rules, err := c.GetRules(t, ch)
		if err != nil {
			return "", fmt.Errorf("nftables: read marker: %w", err)
		}
		if m := markerOf(rules); m != "" {
			return m, nil
		}
	}
	return "", nil
}

// Current reads back the owned table: sets with their elements (as
// prefixes), chains, and rules decoded back into IR matches. Per-element
// timeouts are not returned (Set.Expires is nil, see Normalize); elements
// whose timeout ran out are left out even if the kernel's garbage collector
// has not removed them yet. It returns
// (nil, nil) if the table does not exist. The result is in the normal form
// described at Normalize; set comments are not read back. Rules that are
// not a pattern this package emits come back with UnrecognizedVerdict (and
// whatever matched before the unrecognized expression). The marker chain is
// not included; use Generation. Like Generation, the dumps are retried until
// they describe a single committed ruleset generation.
//
// Current and Generation wait for an Apply of the same Applier in flight,
// so they never see the intermediate states of its staged set rebuilds
// (D16): those are separate commits, each enforcing the old or the new
// policy for every address, but not equal to either ruleset (the rules look
// up a set named <name>__stage, or a final-named copy exists unreferenced).
// Other readers of the table (another Applier, nft) can see them (spec D22).
func (a *Applier) Current(ctx context.Context) (*ir.Ruleset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c, err := a.opts.Dial(0)
	if err != nil {
		return nil, fmt.Errorf("nftables: netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	return snapshot(c, func() (*ir.Ruleset, error) { return a.readCurrent(c) })
}

func (a *Applier) readCurrent(c Conn) (*ir.Ruleset, error) {
	rs, _, err := a.readState(c, false)
	return rs, err
}

// kernelInfo is what readState learns about the owned table beyond the IR
// that Current returns. The element-sync planner needs it to decide whether
// the kernel's table is exactly what this package would have created.
type kernelInfo struct {
	// metaChain: the marker chain exists and is a regular chain.
	metaChain bool
	// marker is the generation marker ("" if absent).
	marker string
	// anomalies describe objects whose properties the IR cannot express
	// and that differ from what compile emits (set flags, key types, a
	// base chain of another type, a marker chain with a hook).
	anomalies []string
	// unrecognized counts rules decoded with UnrecognizedVerdict.
	unrecognized int
	// setComments by set name; only read when requested.
	setComments map[string]string
	// timeoutSets: named sets with the timeout flag.
	timeoutSets map[string]bool
	// expires: per set, the absolute expiry of elements with a timeout,
	// computed as the time the read started plus the time the kernel
	// reported as left (so approximate, see planElements).
	expires map[string]map[netip.Prefix]time.Time
	// kernelSets: per address set, its intervals exactly as the kernel
	// holds them (read back from the kernel only; nil when planning from
	// memory, where they are derived from the remembered prefixes).
	kernelSets map[string]*kernelSet
	// readAt is when the read started (kernelSet expiries are relative to
	// it).
	readAt time.Time
	// noDelta: sets whose changes cannot be written as a delta (they are
	// rebuilt), with the reason (see delta.go).
	noDelta map[string]string
}

// readState reads the owned table (see Current). With comments set it also
// reads set comments. It returns (nil, nil, nil) if the table does not
// exist.
func (a *Applier) readState(c Conn, comments bool) (*ir.Ruleset, *kernelInfo, error) {
	t, err := findTable(c, a.opts.Table)
	if err != nil || t == nil {
		return nil, nil, err
	}
	rs := &ir.Ruleset{Table: t.Name}
	readAt := a.opts.Now()
	info := &kernelInfo{readAt: readAt}

	sets, err := c.GetSets(t)
	if err != nil {
		return nil, nil, fmt.Errorf("nftables: list sets: %w", err)
	}
	anon := map[string]anonContents{}
	for _, s := range sets {
		s.Table = t
		elems, err := c.GetSetElements(s)
		if err != nil {
			return nil, nil, fmt.Errorf("nftables: set %q elements: %w", s.Name, err)
		}
		if s.Anonymous || strings.HasPrefix(s.Name, "__") {
			anon[s.Name] = anonContents{interval: s.Interval, elems: elems}
			continue
		}
		is := ir.Set{Name: s.Name, Size: s.Size}
		switch s.KeyType.Name {
		case nft.TypeIPAddr.Name:
			is.Family = ir.IPv4
		case nft.TypeIP6Addr.Name:
			is.Family = ir.IPv6
		}
		if why := setAnomaly(s, is.Family); why != "" {
			info.anomalies = append(info.anomalies, fmt.Sprintf("set %q: %s", s.Name, why))
		}
		if s.HasTimeout {
			if info.timeoutSets == nil {
				info.timeoutSets = map[string]bool{}
			}
			info.timeoutSets[s.Name] = true
		}
		if is.Family != 0 && s.Interval {
			ps, left, ks, err := decodeAddrSet(elems, int(s.KeyType.Bytes))
			if err != nil {
				return nil, nil, fmt.Errorf("nftables: set %q: %w", s.Name, err)
			}
			is.Elements = ps
			if info.kernelSets == nil {
				info.kernelSets = map[string]*kernelSet{}
			}
			info.kernelSets[s.Name] = ks
			if len(left) > 0 {
				if info.expires == nil {
					info.expires = map[string]map[netip.Prefix]time.Time{}
				}
				exp := make(map[netip.Prefix]time.Time, len(left))
				for p, d := range left {
					exp[p] = readAt.Add(d)
				}
				info.expires[s.Name] = exp
			}
		}
		rs.Sets = append(rs.Sets, is)
	}

	chains, err := tableChains(c, t)
	if err != nil {
		return nil, nil, fmt.Errorf("nftables: %w", err)
	}
	for _, ch := range chains {
		if ch.Name == MetaChain {
			if ch.Hooknum != nil {
				info.anomalies = append(info.anomalies, "marker chain "+MetaChain+" is a base chain")
				continue
			}
			info.metaChain = true
			rules, err := c.GetRules(t, ch)
			if err != nil {
				return nil, nil, fmt.Errorf("nftables: read marker: %w", err)
			}
			info.marker = markerOf(rules)
			continue
		}
		ic := ir.Chain{Name: ch.Name}
		if ch.Hooknum != nil {
			if ch.Type != nft.ChainTypeFilter {
				info.anomalies = append(info.anomalies, fmt.Sprintf("chain %q has type %q", ch.Name, ch.Type))
			}
			ic.Hook = hookName(uint32(*ch.Hooknum))
			if ch.Priority != nil {
				ic.Priority = int(*ch.Priority)
			}
			ic.Policy = ir.Accept
			if ch.Policy != nil && *ch.Policy == nft.ChainPolicyDrop {
				ic.Policy = ir.Drop
			}
		}
		rules, err := c.GetRules(t, ch)
		if err != nil {
			return nil, nil, fmt.Errorf("nftables: chain %q rules: %w", ch.Name, err)
		}
		for _, r := range rules {
			dr, err := decodeRule(r.Exprs, r.UserData, anon)
			if err != nil {
				dr.Verdict, dr.Target = UnrecognizedVerdict, ""
				info.unrecognized++
			}
			ic.Rules = append(ic.Rules, dr)
		}
		rs.Chains = append(rs.Chains, ic)
	}
	if comments {
		if info.setComments, err = c.SetComments(t); err != nil {
			return nil, nil, fmt.Errorf("nftables: set comments: %w", err)
		}
	}
	sortByName(rs)
	return rs, info, nil
}

// setAnomaly reports how a named set differs from the sets compile creates
// (interval set of IPv4/IPv6 addresses, optionally with the timeout flag but
// no default timeout, no other flags), "" if it does not. Whether the
// timeout flag matches the desired set is checked by planElements.
func setAnomaly(s *nft.Set, fam ir.Family) string {
	var bad []string
	if fam == 0 {
		bad = append(bad, "key type "+s.KeyType.Name)
	}
	for _, f := range []struct {
		on   bool
		name string
	}{
		{!s.Interval, "not an interval set"}, {s.Constant, "constant"}, {s.IsMap, "map"},
		{s.Timeout != 0, "default timeout"}, {s.Dynamic, "dynamic"},
		{s.Concatenation, "concatenation"}, {s.AutoMerge, "auto-merge"}, {s.Counter, "counter"},
	} {
		if f.on {
			bad = append(bad, f.name)
		}
	}
	return strings.Join(bad, ", ")
}

// markerOf returns the generation marker held by the marker chain's rules.
func markerOf(rules []*nft.Rule) string {
	for _, r := range rules {
		if s, ok := userdata.GetString(r.UserData, userdata.TypeComment); ok && strings.HasPrefix(s, markerPrefix) {
			return strings.TrimPrefix(s, markerPrefix)
		}
	}
	return ""
}
