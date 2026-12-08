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
	"os/exec"
	"slices"
	"strings"
	"sync"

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
	AddSet(*nft.Set, []nft.SetElement) error
	SetAddElements(*nft.Set, []nft.SetElement) error
	AddChain(*nft.Chain) *nft.Chain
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
	// any table). Readers use it to get a consistent snapshot across
	// several dumps.
	RulesetGen() (uint32, error)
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
}

// Applier implements apply.Applier over netlink. It is safe for concurrent
// use; applies are serialized.
type Applier struct {
	opts Options
	mu   sync.Mutex
	last string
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
	if opts.Dial == nil {
		ns := opts.NetNSFd
		opts.Dial = func(n int) (Conn, error) { return DialNetlink(ns, n) }
	}
	return &Applier{opts: opts}, nil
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
func (a *Applier) Validate(ctx context.Context, rs *ir.Ruleset) error {
	if err := a.checkTable(rs); err != nil {
		return err
	}
	if err := checkStructure(rs); err != nil {
		return fmt.Errorf("nftables: invalid ruleset: %w", err)
	}
	if _, err := compile(rs, ""); err != nil {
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
	return nftCheck(ctx, path, rs.Table, a.opts.TextRenderer(rs))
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

// Apply atomically replaces the owned table with rs in one netlink batch.
// It does not call Validate (callers do; the kernel rejects what is
// structurally wrong, atomically).
func (a *Applier) Apply(ctx context.Context, rs *ir.Ruleset) error {
	if err := a.checkTable(rs); err != nil {
		return err
	}
	gen := Fingerprint(rs)
	p, err := compile(rs, gen)
	if err != nil {
		return fmt.Errorf("nftables: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := a.opts.Dial(p.estimateBytes())
	if err != nil {
		return fmt.Errorf("nftables: netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	if err := p.enqueue(c, a.opts.ElementsPerMessage); err != nil {
		return fmt.Errorf("nftables: building batch: %w", err)
	}
	if err := c.Flush(); err != nil {
		return &ApplyError{Table: rs.Table, Err: err}
	}
	a.last = gen
	return nil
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

// enqueue adds the whole program to c's pending batch.
func (p *program) enqueue(c Conn, perMsg int) error {
	c.AddTable(p.table)
	c.DelTable(p.table)
	c.AddTable(p.table)
	for _, sp := range p.sets {
		if err := c.AddSet(sp.set, nil); err != nil {
			return fmt.Errorf("set %q: %w", sp.set.Name, err)
		}
		for i := 0; i < len(sp.elems); i += perMsg {
			if err := c.SetAddElements(sp.set, sp.elems[i:min(i+perMsg, len(sp.elems))]); err != nil {
				return fmt.Errorf("set %q: %w", sp.set.Name, err)
			}
		}
	}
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
	for _, s := range p.sets {
		n += 256 + len(s.elems)*(int(s.set.KeyType.Bytes)+32)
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

func (c *netlinkConn) RulesetGen() (uint32, error) {
	nl, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: c.netns})
	if err != nil {
		return 0, err
	}
	defer nl.Close()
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

// snapshotRetries bounds how often a multi-dump read is retried when a
// transaction commits in the middle of it.
const snapshotRetries = 20

// snapshot runs read until the ruleset generation is the same before and
// after it, so the dumps it makes describe one committed state.
func snapshot[T any](c Conn, read func() (T, error)) (T, error) {
	var zero T
	for range snapshotRetries {
		before, err := c.RulesetGen()
		if err != nil {
			return zero, fmt.Errorf("nftables: ruleset generation: %w", err)
		}
		v, err := read()
		after, gerr := c.RulesetGen()
		if gerr != nil {
			return zero, fmt.Errorf("nftables: ruleset generation: %w", gerr)
		}
		if before == after {
			return v, err
		}
	}
	return zero, ErrRulesetChanging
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
		for _, r := range rules {
			if s, ok := userdata.GetString(r.UserData, userdata.TypeComment); ok && strings.HasPrefix(s, markerPrefix) {
				return strings.TrimPrefix(s, markerPrefix), nil
			}
		}
	}
	return "", nil
}

// Current reads back the owned table: sets with their elements (as
// prefixes), chains, and rules decoded back into IR matches. It returns
// (nil, nil) if the table does not exist. The result is in the normal form
// described at Normalize; set comments are not read back. Rules that are
// not a pattern this package emits come back with UnrecognizedVerdict (and
// whatever matched before the unrecognized expression). The marker chain is
// not included; use Generation. Like Generation, the dumps are retried until
// they describe a single committed ruleset generation.
func (a *Applier) Current(ctx context.Context) (*ir.Ruleset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := a.opts.Dial(0)
	if err != nil {
		return nil, fmt.Errorf("nftables: netlink: %w", err)
	}
	defer func() { _ = c.CloseLasting() }()
	return snapshot(c, func() (*ir.Ruleset, error) { return a.readCurrent(c) })
}

func (a *Applier) readCurrent(c Conn) (*ir.Ruleset, error) {
	t, err := findTable(c, a.opts.Table)
	if err != nil || t == nil {
		return nil, err
	}
	rs := &ir.Ruleset{Table: t.Name}

	sets, err := c.GetSets(t)
	if err != nil {
		return nil, fmt.Errorf("nftables: list sets: %w", err)
	}
	anon := map[string]anonContents{}
	for _, s := range sets {
		s.Table = t
		elems, err := c.GetSetElements(s)
		if err != nil {
			return nil, fmt.Errorf("nftables: set %q elements: %w", s.Name, err)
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
		if is.Family != 0 && s.Interval {
			ps, err := elementsToPrefixes(elems, int(s.KeyType.Bytes))
			if err != nil {
				return nil, fmt.Errorf("nftables: set %q: %w", s.Name, err)
			}
			is.Elements = ps
		}
		rs.Sets = append(rs.Sets, is)
	}

	chains, err := tableChains(c, t)
	if err != nil {
		return nil, fmt.Errorf("nftables: %w", err)
	}
	for _, ch := range chains {
		if ch.Name == MetaChain {
			continue
		}
		ic := ir.Chain{Name: ch.Name}
		if ch.Hooknum != nil {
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
			return nil, fmt.Errorf("nftables: chain %q rules: %w", ch.Name, err)
		}
		for _, r := range rules {
			dr, err := decodeRule(r.Exprs, r.UserData, anon)
			if err != nil {
				dr.Verdict, dr.Target = UnrecognizedVerdict, ""
			}
			ic.Rules = append(ic.Rules, dr)
		}
		rs.Chains = append(rs.Chains, ic)
	}
	return rs, nil
}
