// Package lists parses, normalizes and hashes IP list files (spec 4.3).
package lists

import "net/netip"

// List is a normalized list: each family sorted, deduplicated, with
// overlapping and adjacent prefixes merged. Single IPs are /32 or /128.
type List struct {
	V4 []netip.Prefix
	V6 []netip.Prefix
}

// Len is the number of prefixes in both families.
func (l List) Len() int { return len(l.V4) + len(l.V6) }
