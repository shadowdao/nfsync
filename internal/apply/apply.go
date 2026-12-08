// Package apply defines the Applier interface. Backends live in
// subpackages (apply/nftables; apply/iptables reserved, decision D2).
package apply

import (
	"context"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Applier makes the kernel enforce a Ruleset. Implementations own exactly one
// table and must never touch anything else.
type Applier interface {
	// Validate checks the ruleset without changing kernel state (for example
	// structural checks, and `nft -c` when the nft tool is installed).
	Validate(ctx context.Context, rs *ir.Ruleset) error
	// Apply atomically replaces the owned table's contents with rs. On error
	// the previous kernel state must be left intact.
	Apply(ctx context.Context, rs *ir.Ruleset) error
	// Current reads back the owned table. It returns (nil, nil) if the table
	// does not exist.
	Current(ctx context.Context) (*ir.Ruleset, error)
}
