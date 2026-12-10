// Package revoke kills established flows of sources that an apply newly
// blocked (spec section 8).
//
// Layer 1, "rules", is the ruleset itself: policy rules are evaluated on
// every packet before the generic ct established accept, so the next packet
// of a revoked flow is dropped. This package adds:
//
//   - "conntrack": delete the conntrack entries of revoked flows, so NAT
//     state and established-accept rules elsewhere (Docker, other tables)
//     stop carrying them;
//   - "sockets": destroy the local TCP sockets of revoked flows
//     (SOCK_DESTROY, CONFIG_INET_DIAG_DESTROY), so applications notice
//     immediately instead of waiting for TCP timeouts.
//
// # What is revoked
//
// A flow is revoked when the new state drops it and the old state did not.
// Rather than diffing prefixes (lists.Diff works at prefix granularity, so
// a split prefix shows up as removed+added), each candidate flow's remote
// address is evaluated against the old and the new state exactly as the
// ruleset does (spec section 5): safe list first (proto, ports, sources),
// then the policy owning the destination port: failed closed → drop,
// failed open → accept, deny lists → drop, allow lists → accept, else the
// mode's default. A port no policy owns is accepted by ct established.
// Old "not drop" and new "drop" means revoke. This covers deny additions,
// allow removals in allow_listed policies (in a deny_listed policy an allow
// removal never changes a verdict: the default is accept and deny beats
// allow), split or merged prefixes, new policies on a port, and staleness
// transitions to failed closed. Failing open never revokes; recovering
// from failed open revokes what the deny lists cover. With no previous configuration
// (baseline) nothing is revoked.
//
// # Candidates
//
// Conntrack: TCP and UDP entries whose original direction is inbound: the
// original destination is a local address and the original source is not
// (this skips loopback and every connection the host itself initiated,
// including the agent's own connections to its config source). The remote
// address is the original source; the port is the original destination
// port, i.e. the pre-DNAT port the policy matched (D3).
//
// Sockets: TCP sockets (not listening, not TIME_WAIT) whose local port has
// a listening socket (so they were accepted, not initiated by this host),
// whose remote address is not local, and whose inode is not owned by this
// process (the agent's own connections are never touched). The remote
// address is the socket's peer, the port its local port. Sockets behind
// DNAT to another port, or inside other network namespaces (containers),
// are not seen; their conntrack entries and the rules still cut them. UDP
// sockets are not destroyed: server UDP sockets are usually unconnected
// and shared by all peers.
//
// # Safety rails
//
//   - Flows the safe list accepts are never killed.
//   - Per policy, the kill is skipped (and flagged in /status) when its
//     flows or sockets exceed revocation.max_kills (default 5000), or its
//     flows exceed the local revocation.max_conntrack_percent of the
//     conntrack table (default 20%, never limiting fewer than 100 flows).
//     The block itself (rules) is in force regardless.
//   - drop_established: false on a policy skips both kill layers for it.
//   - Methods are the intersection of the local revocation.methods and the
//     policy's revocation.methods: the remote config can only narrow.
//
// Killed connections are not restored by a rollback.
package revoke

import (
	"context"
	"errors"
	"fmt"
	"github.com/shadowdao/nfsync/internal/events"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/report"
)

// percentFloor: the max_conntrack_percent limit never limits fewer flows.
const percentFloor = 100

// maxErrors caps the errors kept per run.
const maxErrors = 10

// Flow is a conntrack entry, reduced to what revocation needs.
type Flow struct {
	Proto uint8
	// Orig is the original direction, Reply the reply direction.
	OrigSrc, OrigDst   netip.AddrPort
	ReplySrc, ReplyDst netip.AddrPort
	Zone               uint16
}

// TCP socket states (include/net/tcp_states.h).
const (
	TCPEstablished = 1
	TCPSynRecv     = 3
	TCPFinWait1    = 4
	TCPFinWait2    = 5
	TCPTimeWait    = 6
	TCPClose       = 7
	TCPCloseWait   = 8
	TCPLastAck     = 9
	TCPListen      = 10
	TCPClosing     = 11
)

// Socket is a local socket as reported by sock_diag.
type Socket struct {
	Family uint8 // AF_INET or AF_INET6
	Proto  uint8
	State  uint8
	Local  netip.AddrPort
	Remote netip.AddrPort
	IfIdx  uint32
	Cookie [2]uint32
	Inode  uint32
}

// Conntrack is the conntrack backend.
type Conntrack interface {
	Dump() ([]Flow, error)
	Delete(Flow) error
	Close() error
}

// Sockets is the socket backend.
type Sockets interface {
	// Dump lists TCP sockets of both families in all states.
	Dump() ([]Socket, error)
	Destroy(Socket) error
	Close() error
}

// System provides the backends and host facts. The zero value of each
// field selects the real implementation (see New).
type System struct {
	OpenConntrack func() (Conntrack, error)
	OpenSockets   func() (Sockets, error)
	// LocalAddrs returns the host's addresses (fib "local" type).
	LocalAddrs func() ([]netip.Addr, error)
	// OwnInodes returns the socket inodes held by this process.
	OwnInodes func() (map[uint32]bool, error)
	// ProbeConntrack and ProbeSockets detect support (nil error =
	// supported).
	ProbeConntrack func() error
	ProbeSockets   func() error
}

// Options configures a Revoker.
type Options struct {
	Settings config.RevocationConfig // defaults applied
	// NetNSFd, if non-zero, runs every operation inside that network
	// namespace (tests). Zero means the caller's namespace.
	NetNSFd int
	Log     *slog.Logger
	System  System
}

// Trigger values for Run.
const (
	TriggerApply     = "apply"
	TriggerStaleness = "staleness"
)

// Revoker plans and executes revocations. Not safe for concurrent use
// (the agent calls it under its mutex).
type Revoker struct {
	enabled    bool
	methods    []string
	maxPercent int
	netns      int
	log        *slog.Logger
	sys        System
	ctCap      report.Capability
	sockCap    report.Capability
	probed     bool
}

// New returns a Revoker. It does not touch the kernel until Probe or Run.
func New(o Options) *Revoker {
	r := &Revoker{enabled: true, methods: slices.Clone(config.AllRevocationMethods),
		maxPercent: config.DefaultMaxConntrackPercent, netns: o.NetNSFd, log: o.Log, sys: o.System}
	if o.Settings.Enabled != nil {
		r.enabled = *o.Settings.Enabled
	}
	if o.Settings.Methods != nil {
		r.methods = slices.Clone(o.Settings.Methods)
	}
	if o.Settings.MaxConntrackPercent != nil {
		r.maxPercent = *o.Settings.MaxConntrackPercent
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	r.sys.fillDefaults()
	return r
}

// Probe detects which kill layers work on this host and logs the result.
// Run probes on first use if Probe was not called.
func (r *Revoker) Probe() {
	r.probed = true
	if !r.enabled {
		r.ctCap = report.Capability{Detail: "revocation disabled"}
		r.sockCap = r.ctCap
		return
	}
	check := func(method string, probe func() error) report.Capability {
		if !slices.Contains(r.methods, method) {
			return report.Capability{Detail: "not in local revocation.methods"}
		}
		var err error
		if nerr := withNetNS(r.netns, func() error { err = probe(); return nil }); nerr != nil {
			err = nerr
		}
		if err != nil {
			return report.Capability{Detail: err.Error()}
		}
		return report.Capability{Supported: true}
	}
	r.ctCap = check(config.RevokeConntrack, r.sys.ProbeConntrack)
	r.sockCap = check(config.RevokeSockets, r.sys.ProbeSockets)
	r.log.Info("revocation capabilities", events.Attr(events.Capabilities), "enabled", r.enabled, "methods", r.methods,
		"conntrack", r.ctCap.Supported, "sockets", r.sockCap.Supported)
	if slices.Contains(r.methods, config.RevokeConntrack) && !r.ctCap.Supported {
		r.log.Warn("conntrack revocation unavailable; relying on rules", "reason", r.ctCap.Detail)
	}
	if slices.Contains(r.methods, config.RevokeSockets) && !r.sockCap.Supported {
		r.log.Warn("socket destroy (SOCK_DESTROY) unavailable; falling back to rules and conntrack",
			"reason", r.sockCap.Detail)
	}
}

// Status returns the revocation status for /status (without LastRun).
func (r *Revoker) Status() report.RevocationStatus {
	if !r.probed {
		r.Probe()
	}
	return report.RevocationStatus{Enabled: r.enabled, Methods: slices.Clone(r.methods),
		Conntrack: r.ctCap, Sockets: r.sockCap}
}

// policyPlan is one policy's revocation settings and findings.
type policyPlan struct {
	methods     []string
	conntrack   bool
	sockets     bool
	maxKills    int
	flows       []Flow
	socks       []Socket
	skipped     string
	limit       int
	killedFlows int
	killedSock  int
}

// EffectiveMethods returns the methods for a policy: the local allow-list
// intersected with the policy's methods (all when unset). Rules are always
// in force but listed only when both sides allow it. drop_established:
// false leaves only rules. "proxy" (the built-in proxy's own revocation on
// its listeners) never applies to a policy.
func EffectiveMethods(local []string, rv *config.Revocation) []string {
	var out []string
	for _, m := range local {
		if m == config.RevokeProxy {
			continue
		}
		if rv != nil && len(rv.Methods) > 0 && !slices.Contains(rv.Methods, m) {
			continue
		}
		if rv != nil && rv.DropEstablished != nil && !*rv.DropEstablished && m != config.RevokeRules {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Run revokes the flows that newState blocks and oldState did not (see the
// package documentation). It returns nil when there was nothing to do
// without reading kernel state (disabled, no previous state, or no policy
// with a kill method). ctx bounds nothing inside the kernel calls; it is
// checked between phases.
func (r *Revoker) Run(ctx context.Context, oldState, newState *View, trigger string) *report.RevocationRun {
	if !r.probed {
		r.Probe()
	}
	if !r.enabled || oldState == nil || newState == nil {
		return nil
	}
	start := time.Now()
	plans := make([]*policyPlan, len(newState.Policies))
	needCT, needSock := false, false
	for i, pv := range newState.Policies {
		p := &policyPlan{methods: EffectiveMethods(r.methods, pv.Policy.Revocation), maxKills: config.DefaultMaxKills}
		if rv := pv.Policy.Revocation; rv != nil && rv.MaxKills > 0 {
			p.maxKills = rv.MaxKills
		}
		p.conntrack = slices.Contains(p.methods, config.RevokeConntrack) && r.ctCap.Supported
		p.sockets = slices.Contains(p.methods, config.RevokeSockets) && r.sockCap.Supported
		needCT = needCT || p.conntrack
		needSock = needSock || p.sockets
		plans[i] = p
	}
	if !needCT && !needSock {
		return nil
	}
	run := &report.RevocationRun{At: start, Trigger: trigger}
	addErr := func(err error) {
		r.log.Error("revocation", events.Attr(events.Revocation), "err", err)
		if len(run.Errors) < maxErrors {
			run.Errors = append(run.Errors, err.Error())
		}
	}
	err := withNetNS(r.netns, func() error {
		r.run(ctx, oldState, newState, plans, needCT, needSock, run, addErr)
		return nil
	})
	if err != nil {
		addErr(err)
	}
	for i, p := range plans {
		if len(p.flows) == 0 && len(p.socks) == 0 && p.skipped == "" {
			continue
		}
		run.Policies = append(run.Policies, report.PolicyRevocation{
			Name: newState.Policies[i].Policy.Name, Methods: p.methods,
			Flows: len(p.flows), Sockets: len(p.socks), FlowsKilled: p.killedFlows, SocketsKilled: p.killedSock,
			Skipped: p.skipped, Limit: p.limit,
		})
		run.FlowsKilled += p.killedFlows
		run.SocketsKilled += p.killedSock
	}
	run.DurationMS = float64(time.Since(start).Microseconds()) / 1000
	r.log.Info("revocation", events.Attr(events.Revocation), "trigger", trigger, "flows_killed", run.FlowsKilled,
		"sockets_killed", run.SocketsKilled, "policies", len(run.Policies), "duration_ms", run.DurationMS)
	return run
}

func (r *Revoker) run(ctx context.Context, oldState, newState *View, plans []*policyPlan,
	needCT, needSock bool, run *report.RevocationRun, addErr func(error)) {
	oldE, newE := newEvaluator(oldState), newEvaluator(newState)
	localList, err := r.sys.LocalAddrs()
	if err != nil {
		addErr(fmt.Errorf("local addresses: %w", err))
		return
	}
	local := map[netip.Addr]bool{}
	for _, a := range localList {
		local[a.Unmap()] = true
	}
	isLocal := func(a netip.Addr) bool {
		a = a.Unmap()
		return local[a] || a.IsLoopback() || a.IsUnspecified()
	}

	var ct Conntrack
	tableSize := 0
	if needCT {
		ct, err = r.sys.OpenConntrack()
		if err != nil {
			addErr(fmt.Errorf("conntrack: %w", err))
		} else {
			defer ct.Close()
			flows, err := ct.Dump()
			if err != nil {
				addErr(fmt.Errorf("conntrack dump: %w", err))
				ct = nil // closed by the defer above
			}
			tableSize = len(flows)
			run.ConntrackEntries = tableSize
			for _, f := range flows {
				if f.Proto != ProtoTCP && f.Proto != ProtoUDP {
					continue
				}
				src, dst := f.OrigSrc.Addr(), f.OrigDst.Addr()
				if !isLocal(dst) || isLocal(src) {
					continue // not inbound to this host
				}
				blocked, pi := newlyBlocked(oldE, newE, src, f.Proto, f.OrigDst.Port())
				if blocked && plans[pi].conntrack {
					plans[pi].flows = append(plans[pi].flows, f)
				}
			}
		}
	}
	if ctx.Err() != nil {
		addErr(ctx.Err())
		return
	}

	var sk Sockets
	if needSock {
		sk, err = r.sys.OpenSockets()
		if err != nil {
			addErr(fmt.Errorf("sockets: %w", err))
		} else {
			defer sk.Close()
			if err := r.planSockets(sk, oldE, newE, plans, isLocal); err != nil {
				addErr(err)
				sk = nil
			}
		}
	}

	// Limits.
	for _, p := range plans {
		switch {
		case len(p.flows) > p.maxKills || len(p.socks) > p.maxKills:
			p.skipped, p.limit = "max_kills", p.maxKills
		case r.maxPercent > 0 && tableSize > 0 && len(p.flows) > max(tableSize*r.maxPercent/100, percentFloor):
			p.skipped, p.limit = "max_conntrack_percent", max(tableSize*r.maxPercent/100, percentFloor)
		}
	}
	for i, p := range plans {
		if p.skipped != "" {
			r.log.Warn("revocation skipped: blast-radius limit exceeded; the block is in force but established flows were not killed", events.Attr(events.RevocationSkip),
				"policy", newState.Policies[i].Policy.Name, "limit", p.skipped, "max", p.limit,
				"flows", len(p.flows), "sockets", len(p.socks))
		}
	}

	if ctx.Err() != nil {
		addErr(ctx.Err())
		return
	}
	// Sockets first: the RST tells the peer right away; then the
	// conntrack entries (including the ones the RST moved to CLOSE).
	if sk != nil {
		for _, p := range plans {
			if p.skipped != "" {
				continue
			}
			for _, s := range p.socks {
				if err := sk.Destroy(s); err != nil {
					if !errors.Is(err, errGone) {
						addErr(fmt.Errorf("destroy socket %s -> %s: %w", s.Local, s.Remote, err))
					}
					continue
				}
				p.killedSock++
			}
		}
	}
	if ct != nil {
		for _, p := range plans {
			if p.skipped != "" {
				continue
			}
			for _, f := range p.flows {
				if err := ct.Delete(f); err != nil {
					if !errors.Is(err, errGone) {
						addErr(fmt.Errorf("delete conntrack entry %s -> %s: %w", f.OrigSrc, f.OrigDst, err))
					}
					continue
				}
				p.killedFlows++
			}
		}
	}
}

// errGone is returned (wrapped) by backends when the flow or socket no
// longer exists; it is not counted and not reported.
var errGone = errors.New("no longer exists")

func (r *Revoker) planSockets(sk Sockets, oldE, newE *evaluator, plans []*policyPlan, isLocal func(netip.Addr) bool) error {
	socks, err := sk.Dump()
	if err != nil {
		return fmt.Errorf("socket dump: %w", err)
	}
	own, err := r.sys.OwnInodes()
	if err != nil {
		return fmt.Errorf("own sockets: %w", err)
	}
	listening := map[uint16]bool{}
	for _, s := range socks {
		if s.Proto == ProtoTCP && s.State == TCPListen {
			listening[s.Local.Port()] = true
		}
	}
	for _, s := range socks {
		if s.Proto != ProtoTCP || own[s.Inode] && s.Inode != 0 {
			continue
		}
		switch s.State {
		case TCPEstablished, TCPSynRecv, TCPFinWait1, TCPFinWait2, TCPCloseWait, TCPLastAck, TCPClosing:
		default:
			continue
		}
		if !listening[s.Local.Port()] || isLocal(s.Remote.Addr()) {
			continue // initiated by this host, or local traffic
		}
		blocked, pi := newlyBlocked(oldE, newE, s.Remote.Addr().Unmap(), ProtoTCP, s.Local.Port())
		if blocked && plans[pi].sockets {
			plans[pi].socks = append(plans[pi].socks, s)
		}
	}
	return nil
}

func (s *System) fillDefaults() {
	if s.OpenConntrack == nil {
		s.OpenConntrack = openConntrack
	}
	if s.OpenSockets == nil {
		s.OpenSockets = openSockDiag
	}
	if s.LocalAddrs == nil {
		s.LocalAddrs = localAddrs
	}
	if s.OwnInodes == nil {
		s.OwnInodes = ownInodes
	}
	if s.ProbeConntrack == nil {
		s.ProbeConntrack = probeConntrack
	}
	if s.ProbeSockets == nil {
		s.ProbeSockets = probeSockDestroy
	}
}
