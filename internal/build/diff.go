package build

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

// DefaultMaxPrefixes caps the added/removed prefixes printed per list by
// the text and markdown diff formats.
const DefaultMaxPrefixes = 50

// Change statuses.
const (
	StatusAdded     = "added"
	StatusRemoved   = "removed"
	StatusChanged   = "changed"
	StatusUnchanged = "unchanged"
)

// ReleaseInfo summarizes one side of a diff.
type ReleaseInfo struct {
	Location    string    `json:"location"`
	Exists      bool      `json:"exists"`
	Version     uint64    `json:"version,omitempty"`
	Environment string    `json:"environment,omitempty"`
	Expires     time.Time `json:"expires,omitzero"`
}

// ListDiff is the change of one list.
type ListDiff struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// OldCount and NewCount are prefix counts (0 for a missing side).
	OldCount int `json:"old_count"`
	NewCount int `json:"new_count"`
	// Added and Removed are the prefix-level changes (lists.Diff).
	Added   []netip.Prefix `json:"added"`
	Removed []netip.Prefix `json:"removed"`
	// OldSource and NewSource are the per-list source overrides.
	OldSource string `json:"old_source,omitempty"`
	NewSource string `json:"new_source,omitempty"`
}

// FieldChange is one changed policy field, values in compact JSON ("" when
// the field is unset on that side).
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// PolicyDiff is the change of one policy, matched by name.
type PolicyDiff struct {
	Name    string        `json:"name"`
	Status  string        `json:"status"`
	Changes []FieldChange `json:"changes,omitempty"`
}

// DiffResult compares two releases. Lists and Policies hold only entries
// that changed, sorted by name.
type DiffResult struct {
	Old      ReleaseInfo  `json:"old"`
	New      ReleaseInfo  `json:"new"`
	Lists    []ListDiff   `json:"lists"`
	Policies []PolicyDiff `json:"policies"`
	// Proxy holds the proxy stanza's changed listeners, backends and
	// timeouts (decision D18).
	Proxy []ProxyDiff `json:"proxy"`
}

// HasChanges reports whether the releases differ in what agents enforce:
// lists, policies, the proxy stanza or environment. Version and expiry
// alone change on every build and do not count.
func (d *DiffResult) HasChanges() bool {
	return len(d.Lists) > 0 || len(d.Policies) > 0 || len(d.Proxy) > 0 || d.Old.Environment != d.New.Environment
}

// Diff compares old and new. old may be nil (no previous release).
func Diff(old, new *Release) *DiffResult {
	d := &DiffResult{Old: info(old), New: info(new), Lists: []ListDiff{}, Policies: []PolicyDiff{}, Proxy: []ProxyDiff{}}
	oldRefs, newRefs := refs(old), refs(new)
	names := map[string]bool{}
	for n := range oldRefs {
		names[n] = true
	}
	for n := range newRefs {
		names[n] = true
	}
	for _, name := range sortedKeys(names) {
		or, inOld := oldRefs[name]
		nr, inNew := newRefs[name]
		var ol, nl lists.List
		if inOld {
			ol = old.Lists[name]
		}
		if inNew {
			nl = new.Lists[name]
		}
		ld := ListDiff{Name: name, OldCount: ol.Len(), NewCount: nl.Len(), OldSource: or.Source, NewSource: nr.Source}
		added, removed := lists.Diff(ol, nl)
		ld.Added = concat(added)
		ld.Removed = concat(removed)
		switch {
		case !inOld:
			ld.Status = StatusAdded
		case !inNew:
			ld.Status = StatusRemoved
		case or.SHA256 != nr.SHA256 || or.Source != nr.Source || len(ld.Added) > 0 || len(ld.Removed) > 0:
			ld.Status = StatusChanged
		default:
			continue
		}
		d.Lists = append(d.Lists, ld)
	}

	oldPols, newPols := policies(old), policies(new)
	pnames := map[string]bool{}
	for n := range oldPols {
		pnames[n] = true
	}
	for n := range newPols {
		pnames[n] = true
	}
	for _, name := range sortedKeys(pnames) {
		op, inOld := oldPols[name]
		np, inNew := newPols[name]
		switch {
		case !inOld:
			d.Policies = append(d.Policies, PolicyDiff{Name: name, Status: StatusAdded, Changes: policyFields(nil, &np)})
		case !inNew:
			d.Policies = append(d.Policies, PolicyDiff{Name: name, Status: StatusRemoved, Changes: policyFields(&op, nil)})
		default:
			if ch := policyFields(&op, &np); len(ch) > 0 {
				d.Policies = append(d.Policies, PolicyDiff{Name: name, Status: StatusChanged, Changes: ch})
			}
		}
	}
	d.Proxy = append(d.Proxy, diffProxy(old, new)...)
	return d
}

func info(r *Release) ReleaseInfo {
	if r == nil {
		return ReleaseInfo{}
	}
	return ReleaseInfo{Location: r.Location, Exists: true, Version: r.Manifest.Version,
		Environment: r.Manifest.Environment, Expires: r.Manifest.Expires.UTC()}
}

func refs(r *Release) map[string]config.ListRef {
	if r == nil || r.Manifest.Filter == nil {
		return nil
	}
	return r.Manifest.Filter.Lists
}

func policies(r *Release) map[string]config.Policy {
	out := map[string]config.Policy{}
	if r == nil || r.Manifest.Filter == nil {
		return out
	}
	for _, p := range r.Manifest.Filter.Policies {
		out[p.Name] = p
	}
	return out
}

func concat(l lists.List) []netip.Prefix {
	out := make([]netip.Prefix, 0, l.Len())
	out = append(out, l.V4...)
	return append(out, l.V6...)
}

// policyFields lists the fields that differ between a and b (either may be
// nil). on_failure "" is treated as "closed".
func policyFields(a, b *config.Policy) []FieldChange {
	type field struct {
		name string
		get  func(p *config.Policy) any
	}
	fields := []field{
		{"ports", func(p *config.Policy) any { return portsValue(p.Ports) }},
		{"mode", func(p *config.Policy) any { return nilIfZero(p.Mode) }},
		{"allow", func(p *config.Policy) any { return nilIfEmpty(p.Allow) }},
		{"deny", func(p *config.Policy) any { return nilIfEmpty(p.Deny) }},
		{"on_failure", func(p *config.Policy) any {
			if p.OnFailure == "" {
				return config.FailClosed
			}
			return p.OnFailure
		}},
		{"max_staleness", func(p *config.Policy) any {
			if p.MaxStaleness == nil {
				return nil
			}
			return p.MaxStaleness
		}},
		{"revocation", func(p *config.Policy) any {
			if p.Revocation == nil {
				return nil
			}
			return p.Revocation
		}},
	}
	var out []FieldChange
	for _, f := range fields {
		var av, bv string
		if a != nil {
			av = compactJSON(f.get(a))
		}
		if b != nil {
			bv = compactJSON(f.get(b))
		}
		if av != bv {
			out = append(out, FieldChange{Field: f.name, Old: av, New: bv})
		}
	}
	return out
}

// portsValue is Ports with empty protocols dropped, or nil.
func portsValue(p config.Ports) any {
	if len(p.TCP) == 0 && len(p.UDP) == 0 {
		return nil
	}
	return p
}

func nilIfZero(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nilIfEmpty(s []string) any {
	if len(s) == 0 {
		return nil
	}
	return s
}

func compactJSON(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// WriteJSON writes d as indented JSON with every changed prefix.
func (d *DiffResult) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// WriteText writes a plain-text report, printing at most maxPrefixes added
// and removed prefixes per list (<= 0 means DefaultMaxPrefixes).
func (d *DiffResult) WriteText(w io.Writer, maxPrefixes int) error {
	if maxPrefixes <= 0 {
		maxPrefixes = DefaultMaxPrefixes
	}
	var b strings.Builder
	b.WriteString(d.headerText())
	if !d.HasChanges() {
		b.WriteString("\nNo changes to policies or lists.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	if len(d.Policies) > 0 {
		b.WriteString("\nPolicies:\n")
		for _, p := range d.Policies {
			fmt.Fprintf(&b, "  %s %s\n", p.Status, p.Name)
			for _, c := range p.Changes {
				fmt.Fprintf(&b, "      %s: %s\n", c.Field, fieldChangeText(c))
			}
		}
	}
	if len(d.Lists) > 0 {
		b.WriteString("\nLists:\n")
		for _, l := range d.Lists {
			fmt.Fprintf(&b, "  %s %s (%s)\n", l.Status, l.Name, l.countText())
			if l.OldSource != l.NewSource && l.Status == StatusChanged {
				fmt.Fprintf(&b, "      source: %s\n", fieldChangeText(FieldChange{Old: l.OldSource, New: l.NewSource}))
			}
			writePrefixes(&b, "      + ", l.Added, maxPrefixes)
			writePrefixes(&b, "      - ", l.Removed, maxPrefixes)
		}
	}
	writeProxyText(&b, d.Proxy)
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteMarkdown writes a report suitable for a pull request comment.
func (d *DiffResult) WriteMarkdown(w io.Writer, maxPrefixes int) error {
	if maxPrefixes <= 0 {
		maxPrefixes = DefaultMaxPrefixes
	}
	var b strings.Builder
	b.WriteString("### nfsync diff\n\n")
	b.WriteString("| | Old | New |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| Location | %s | %s |\n", mdCode(orNone(d.Old.Location)), mdCode(d.New.Location))
	if d.Old.Exists {
		fmt.Fprintf(&b, "| Version | %d | %d |\n", d.Old.Version, d.New.Version)
		fmt.Fprintf(&b, "| Environment | %s | %s |\n", mdCode(d.Old.Environment), mdCode(d.New.Environment))
		fmt.Fprintf(&b, "| Expires | %s | %s |\n", fmtTime(d.Old.Expires), fmtTime(d.New.Expires))
	} else {
		fmt.Fprintf(&b, "| Version | (none) | %d |\n", d.New.Version)
		fmt.Fprintf(&b, "| Environment | | %s |\n", mdCode(d.New.Environment))
		fmt.Fprintf(&b, "| Expires | | %s |\n", fmtTime(d.New.Expires))
	}
	if !d.HasChanges() {
		b.WriteString("\nNo changes to policies or lists.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	if len(d.Policies) > 0 {
		b.WriteString("\n#### Policies\n\n| Policy | Change | Field | Old | New |\n|---|---|---|---|---|\n")
		for _, p := range d.Policies {
			for i, c := range p.Changes {
				name, status := mdCode(p.Name), p.Status
				if i > 0 {
					name, status = "", ""
				}
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", name, status, c.Field, mdCode(c.Old), mdCode(c.New))
			}
		}
	}
	if len(d.Lists) > 0 {
		b.WriteString("\n#### Lists\n\n| List | Change | Entries | Added | Removed |\n|---|---|---|---|---|\n")
		for _, l := range d.Lists {
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %d |\n", mdCode(l.Name), l.Status, l.countText(), len(l.Added), len(l.Removed))
		}
		for _, l := range d.Lists {
			if len(l.Added) == 0 && len(l.Removed) == 0 && l.OldSource == l.NewSource {
				continue
			}
			fmt.Fprintf(&b, "\n<details><summary><code>%s</code>: +%d / -%d</summary>\n\n```diff\n", l.Name, len(l.Added), len(l.Removed))
			if l.OldSource != l.NewSource && l.Status == StatusChanged {
				fmt.Fprintf(&b, "# source: %s\n", fieldChangeText(FieldChange{Old: l.OldSource, New: l.NewSource}))
			}
			writePrefixes(&b, "+ ", l.Added, maxPrefixes)
			writePrefixes(&b, "- ", l.Removed, maxPrefixes)
			b.WriteString("```\n\n</details>\n")
		}
	}
	writeProxyMarkdown(&b, d.Proxy)
	_, err := io.WriteString(w, b.String())
	return err
}

func (d *DiffResult) headerText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "old: %s\nnew: %s\n", orNone(d.Old.Location), d.New.Location)
	if !d.Old.Exists {
		fmt.Fprintf(&b, "version:     (none) -> %d\n", d.New.Version)
		fmt.Fprintf(&b, "environment: (none) -> %s\n", d.New.Environment)
		fmt.Fprintf(&b, "expires:     (none) -> %s\n", fmtTime(d.New.Expires))
		return b.String()
	}
	fmt.Fprintf(&b, "version:     %s\n", arrow(fmt.Sprint(d.Old.Version), fmt.Sprint(d.New.Version)))
	fmt.Fprintf(&b, "environment: %s\n", arrow(d.Old.Environment, d.New.Environment))
	fmt.Fprintf(&b, "expires:     %s\n", arrow(fmtTime(d.Old.Expires), fmtTime(d.New.Expires)))
	return b.String()
}

func (l ListDiff) countText() string {
	switch l.Status {
	case StatusAdded:
		return entries(l.NewCount)
	case StatusRemoved:
		return entries(l.OldCount)
	}
	return fmt.Sprintf("%d -> %s", l.OldCount, entries(l.NewCount))
}

func entries(n int) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}

func writePrefixes(b *strings.Builder, mark string, ps []netip.Prefix, max int) {
	for i, p := range ps {
		if i == max {
			fmt.Fprintf(b, "%s... and %d more\n", mark, len(ps)-max)
			return
		}
		b.WriteString(mark)
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
}

func fieldChangeText(c FieldChange) string {
	return orNone(c.Old) + " -> " + orNone(c.New)
}

func arrow(a, b string) string {
	if a == b {
		return a + " (unchanged)"
	}
	return a + " -> " + b
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// mdCode wraps s in backticks for a markdown table cell ("" stays empty).
// Pipes are escaped so they do not split the cell.
func mdCode(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "|", `\|`)
	if strings.Contains(s, "`") {
		return "`` " + s + " ``"
	}
	return "`" + s + "`"
}
