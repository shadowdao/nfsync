// Package lists parses, normalizes and hashes IP list files (spec 4.3).
//
// A list entry may carry an absolute expiry in its trailing comment
// ("203.0.113.7 # abuse ticket 42 expires=2026-12-09T00:00Z"). Parsing and
// normalization never consult the clock: a List keeps every entry together
// with its expiry, and callers decide what "now" is with List.Unexpired and
// List.Expired.
package lists

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// List is a normalized list: each family sorted by (address, prefix length),
// deduplicated, masked, non-overlapping, with sibling prefixes of equal
// expiry merged. Single IPs are /32 or /128.
type List struct {
	V4 []netip.Prefix
	V6 []netip.Prefix
	// Expires is the absolute expiry (UTC) of prefixes that carry one; keys
	// are elements of V4/V6; prefixes not in the map are permanent. nil when
	// no prefix expires.
	Expires map[netip.Prefix]time.Time
}

// Entry is one parsed list entry. A zero Expires means permanent.
type Entry struct {
	Prefix  netip.Prefix
	Expires time.Time
}

// Len is the number of prefixes in both families.
func (l List) Len() int { return len(l.V4) + len(l.V6) }

// Unexpired returns l without the prefixes whose expiry is at or before now
// (an entry expiring at T is in effect for instants strictly before T). When
// l has no expiring prefixes it returns l itself, without copying. The
// result's Expires is nil when no expiring prefix remains. For a normalized
// List the result is again normalized: it equals what NormalizeEntries
// returns for the input entries that have not expired at now.
func (l List) Unexpired(now time.Time) List {
	if len(l.Expires) == 0 {
		return l
	}
	out := List{V4: keepUnexpired(l.V4, l.Expires, now), V6: keepUnexpired(l.V6, l.Expires, now)}
	for _, fam := range [][]netip.Prefix{out.V4, out.V6} {
		for _, p := range fam {
			if exp, ok := l.Expires[p]; ok {
				if out.Expires == nil {
					out.Expires = make(map[netip.Prefix]time.Time)
				}
				out.Expires[p] = exp
			}
		}
	}
	return out
}

// Expired returns the prefixes of l whose expiry is at or before now, IPv4
// first, then IPv6, each family sorted.
func (l List) Expired(now time.Time) []netip.Prefix {
	if len(l.Expires) == 0 {
		return nil
	}
	var out []netip.Prefix
	for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
		start := len(out)
		for _, p := range fam {
			if exp, ok := l.Expires[p]; ok && !exp.After(now) {
				out = append(out, p)
			}
		}
		slices.SortFunc(out[start:], comparePrefix)
	}
	return out
}

func keepUnexpired(ps []netip.Prefix, exps map[netip.Prefix]time.Time, now time.Time) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if exp, ok := exps[p]; ok && !exp.After(now) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ExpiredSummary describes the entries of l expired at now, for warnings:
// "2 entries expired before 2026-12-08T12:00:00Z: 203.0.113.9/32 (expired
// 2026-12-08T11:00:00Z), ...", listing at most max entries. It returns ""
// if none expired.
func ExpiredSummary(l List, now time.Time, max int) string {
	exp := l.Expired(now)
	if len(exp) == 0 {
		return ""
	}
	var b strings.Builder
	noun := "entries"
	if len(exp) == 1 {
		noun = "entry"
	}
	fmt.Fprintf(&b, "%d %s expired before %s: ", len(exp), noun, now.UTC().Format(time.RFC3339))
	for i, p := range exp {
		if i == max {
			fmt.Fprintf(&b, ", ... and %d more", len(exp)-max)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s (expired %s)", p, l.Expires[p].UTC().Format(time.RFC3339Nano))
	}
	return b.String()
}
