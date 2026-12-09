// Package render turns the agent's desired state into an ir.Ruleset
// (spec section 5, decisions D3/D4/D6) and prints an ir.Ruleset as an
// `nft -f` script.
package render

import (
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

// PolicyState is how a policy is rendered.
type PolicyState int

const (
	// Enforcing: normal rendering of deny/allow sets and default verdict.
	Enforcing PolicyState = iota
	// FailedClosed: lists unavailable or max_staleness exceeded with
	// on_failure "closed": all traffic to the policy's ports is dropped
	// (safe list still applies, since it is evaluated first).
	FailedClosed
	// FailedOpen: on_failure "open" honored because the local config has
	// allow_fail_open: all traffic to the policy's ports is accepted.
	FailedOpen
	// FailedClosedNew: max_staleness exceeded with on_failure "closed_new":
	// new connections to the policy's ports are dropped, packets of
	// established (and related) ones are accepted.
	FailedClosedNew
)

// PolicyInput is one policy plus its rendering state.
type PolicyInput struct {
	Policy config.Policy
	State  PolicyState
}

// Input is everything the renderer needs. It must already be validated.
type Input struct {
	Table          string
	DefaultInbound string // config.InboundDrop | config.InboundAccept
	SafeList       []config.SafeEntry
	Policies       []PolicyInput
	// Lists by name; every list named by an Enforcing policy must be present.
	Lists map[string]lists.List
	// DropLog, when set, logs dropped packets (see DropLog).
	DropLog *DropLog
}

// DropLog configures drop logging: every drop rule gets a twin just before
// it with the same match and a rate-limited NFLOG statement whose prefix is
// the drop rule's comment (DropLogPrefix). The safe list and accept rules
// are never logged.
type DropLog struct {
	Group          uint16
	Rate, Burst    uint32
	DefaultInbound bool // also log the final default_inbound drop
}

// DropLogSnaplen is the number of bytes of each logged packet copied to
// the agent: enough for an IPv6 header, a few extension headers and the
// TCP/UDP ports.
const DropLogSnaplen = 128
