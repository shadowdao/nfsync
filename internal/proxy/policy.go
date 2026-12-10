package proxy

import (
	"net/netip"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/ipset"
	"github.com/shadowdao/nfsync/internal/proxy/tlshello"
)

// Listener states (design note section 6), as in the agent's policy_state.
const (
	StateEnforcing       = "enforcing"
	StateFailedClosed    = "failed_closed"
	StateFailedClosedNew = "failed_closed_new"
	StateFailedOpen      = "failed_open"
)

// Verdicts of a connection (the proxy_conn event's verdict).
const (
	VerdictAllow         = "allow"
	VerdictDeny          = "deny"
	VerdictBadHeader     = "bad_header"
	VerdictNoServer      = "no_server"
	VerdictConnectFailed = "connect_failed"
	VerdictFailClosed    = "fail_closed"
	// VerdictLimited: a per-client limit (reason per_client_connections
	// or per_client_rate).
	VerdictLimited = "limited"
	// VerdictNoRoute: no route matched and the listener has no default
	// backend.
	VerdictNoRoute = "no_route"
)

// namedSet is one list of a listener.
type namedSet struct {
	name string
	set  *ipset.Set
}

// policy is the immutable per-listener part of a snapshot that decides
// which clients may connect.
type policy struct {
	l     handoff.Listener
	deny  []namedSet
	allow []namedSet
	// allowFailOpen is the handoff's local.allow_fail_open.
	allowFailOpen bool
	// router routes by TLS server name (listeners with routes), else nil.
	router *tlshello.Router
}

// state returns the listener's staleness state at now, given the time
// staleness counts from (zero: unknown, treated as fresh).
func (p *policy) state(ref, now time.Time) string {
	if p.l.MaxStaleness <= 0 || ref.IsZero() || now.Sub(ref) <= p.l.MaxStaleness.D() {
		return StateEnforcing
	}
	switch p.l.OnFailure {
	case config.FailClosedNew:
		return StateFailedClosedNew
	case config.FailOpen:
		if p.allowFailOpen {
			return StateFailedOpen
		}
	}
	return StateFailedClosed
}

// admit decides a new connection from client in state st: the verdict and,
// for denials, the reason ("deny:<list>", "not_in_allow", "stale_closed").
func (p *policy) admit(client netip.Addr, st string, now time.Time) (verdict, reason string) {
	switch st {
	case StateFailedClosed, StateFailedClosedNew:
		return VerdictFailClosed, "stale_closed"
	case StateFailedOpen:
		return VerdictAllow, "failed_open"
	}
	if ok, reason := p.lists(client, now); !ok {
		return VerdictDeny, reason
	}
	return VerdictAllow, ""
}

// lists evaluates the deny lists, then the allow lists if any.
func (p *policy) lists(client netip.Addr, now time.Time) (bool, string) {
	for _, d := range p.deny {
		if d.set.Contains(client, now) {
			return false, "deny:" + d.name
		}
	}
	if len(p.allow) == 0 {
		return true, ""
	}
	for _, a := range p.allow {
		if a.set.Contains(client, now) {
			return true, ""
		}
	}
	return false, "not_in_allow"
}

// keeps reports whether an established connection from client may stay
// in state st (revocation): failed closed drops everything, closed_new
// and failed open keep established connections, enforcing uses the lists.
// This matches the nftables path, where closed_new accepts established
// flows (D25).
func (p *policy) keeps(client netip.Addr, st string, now time.Time) bool {
	switch st {
	case StateFailedClosed:
		return false
	case StateFailedClosedNew, StateFailedOpen:
		return true
	}
	ok, _ := p.lists(client, now)
	return ok
}

// sameLists reports whether p and q evaluate identically (same list
// names in the same roles, and equal sets).
func (p *policy) sameLists(q *policy) bool {
	eq := func(a, b []namedSet) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i].name != b[i].name || !a[i].set.Equal(b[i].set) {
				return false
			}
		}
		return true
	}
	return eq(p.deny, q.deny) && eq(p.allow, q.allow)
}
