package build

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/sign"
)

// DefaultMaxChangePercent is the default threshold of the list size change
// warning (spec section 10).
const DefaultMaxChangePercent = 50

// maxOverlapWarnings caps the safe-list overlap warnings.
const maxOverlapWarnings = 50

// Options tunes Build.
type Options struct {
	// Version is the manifest version. Zero means Now as Unix seconds.
	Version uint64
	// Now is the build time (expires = Now + expires_in). Zero means
	// time.Now(). It is truncated to whole seconds.
	Now time.Time
	// Lenient masks list entries with host bits set (with a warning)
	// instead of rejecting them. Default is strict, as for validate --strict.
	Lenient bool
	// SafeList, if set (from the agent config), enables the deny-list /
	// safe-list overlap warnings.
	SafeList []config.SafeEntry
	// AgentEnvironment, if set, must equal the project's environment
	// (a mismatch is a warning).
	AgentEnvironment string
	// Previous, if set, is the last published release: the new version must
	// be greater, and list size changes beyond MaxChangePercent are warned.
	Previous *Release
	// MaxChangePercent is the list size change warning threshold versus
	// Previous. Zero disables the check.
	MaxChangePercent int
}

// BuiltList is one normalized list of a build.
type BuiltList struct {
	Name string
	// File is the input file as written in the project.
	File string
	// Ref is the release path, lists/<name>.<sha256>.txt.
	Ref    string
	SHA256 string
	Source string
	// Data is the canonical list text (lists.Format), the published bytes.
	Data []byte
	List lists.List
}

// Result is a built release, held in memory until Write.
type Result struct {
	Manifest *config.Manifest
	// ManifestJSON is the canonical config.json.
	ManifestJSON []byte
	// Lists are sorted by name.
	Lists []BuiltList
	// Signature is config.json.sig after Sign; nil before.
	Signature []byte
	KeyID     string
	// Warnings are the safety warnings (spec section 10), in a stable order.
	Warnings []string
}

// Build parses and normalizes every list of project p (whose files are
// relative to dir), assembles and validates the manifest, and runs the
// safety checks. Errors carry file:line (lists) or the project file's JSON
// paths; warnings are returned in Result.Warnings.
func Build(dir string, p *Project, o Options) (*Result, error) {
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	version := o.Version
	if version == 0 {
		version = uint64(now.Unix())
	}
	res := &Result{}

	m := &config.Manifest{
		Schema:        config.ManifestSchemaID,
		SchemaVersion: config.SchemaVersion,
		Version:       version,
		Environment:   p.Environment,
		Expires:       now.Add(p.Expiry()),
		Filter:        &config.Filter{Policies: p.Policies, Lists: map[string]config.ListRef{}},
		Proxy:         p.Proxy,
	}
	if m.Filter.Policies == nil {
		m.Filter.Policies = []config.Policy{}
	}

	var parseErrs []error
	for _, name := range sortedKeys(p.Lists) {
		pl := p.Lists[name]
		path := pl.File
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, filepath.FromSlash(path))
		}
		f, err := os.Open(path)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Errorf("%s: lists.%s.file: %w", ProjectFile, name, err))
			continue
		}
		l, warns, err := lists.ParseWithOptions(path, f, lists.ParseOptions{Strict: !o.Lenient})
		f.Close()
		for _, w := range warns {
			res.Warnings = append(res.Warnings, w.String())
		}
		if err != nil {
			parseErrs = append(parseErrs, err)
			continue
		}
		// Entries already expired at build time are left out of the
		// release (the agent would drop them anyway), with a warning.
		if sum := lists.ExpiredSummary(l, now, 10); sum != "" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %s; left out of the release", path, sum))
			l = l.Unexpired(now)
		}
		data := lists.Format(l)
		sum := lists.SHA256Hex(data)
		bl := BuiltList{Name: name, File: pl.File, Ref: "lists/" + name + "." + sum + ".txt", SHA256: sum,
			Source: pl.Source, Data: data, List: l}
		res.Lists = append(res.Lists, bl)
		m.Filter.Lists[name] = config.ListRef{Ref: bl.Ref, SHA256: sum, Source: pl.Source}
	}
	if len(parseErrs) > 0 {
		return nil, errors.Join(parseErrs...)
	}

	warns, err := config.ValidateManifest(m, config.ValidateOptions{AllowFailOpen: true})
	for _, w := range warns {
		res.Warnings = append(res.Warnings, projectWarning(w))
	}
	if err != nil {
		return nil, projectErr(err)
	}
	sizes := map[string]int{}
	byName := map[string]lists.List{}
	for _, bl := range res.Lists {
		sizes[bl.Name] = bl.List.Len()
		byName[bl.Name] = bl.List
		for _, w := range config.WarnDenyAll(m, bl.Name, lists.ContainsDefaultRoute(bl.List)) {
			res.Warnings = append(res.Warnings, projectWarning(w))
		}
	}
	if err := config.ValidateListSizes(m, sizes, nil, 0); err != nil {
		return nil, projectErr(err)
	}
	res.Warnings = append(res.Warnings, allowListsExpire(m, byName)...)

	if o.AgentEnvironment != "" && o.AgentEnvironment != p.Environment {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s: environment: project is for %q but the agent config is for %q",
			ProjectFile, p.Environment, o.AgentEnvironment))
	}
	res.Warnings = append(res.Warnings, SafeListOverlaps(m, byName, o.SafeList)...)

	if prev := o.Previous; prev != nil {
		if version <= prev.Manifest.Version {
			return nil, fmt.Errorf("version %d is not greater than the previous release's version %d (%s)",
				version, prev.Manifest.Version, prev.Location)
		}
		res.Warnings = append(res.Warnings, SizeChanges(prev.Lists, byName, o.MaxChangePercent)...)
	}

	js, err := MarshalManifest(m)
	if err != nil {
		return nil, err
	}
	if len(js) > config.MaxManifestSize {
		return nil, fmt.Errorf("%s is %d bytes, over the agent's %d byte limit", ManifestName, len(js), config.MaxManifestSize)
	}
	res.Manifest, res.ManifestJSON = m, js
	return res, nil
}

// MarshalManifest returns the canonical published form of m: plain JSON,
// fields in struct order, map keys sorted, two-space indent, no HTML
// escaping, trailing newline. Equal manifests give equal bytes.
func MarshalManifest(m *config.Manifest) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Sign signs ManifestJSON with priv, filling Signature and KeyID.
func (r *Result) Sign(priv ed25519.PrivateKey, keyID string) error {
	if keyID == "" {
		return errors.New("signing key has no key id (Key-Id header)")
	}
	sig, err := sign.Sign(r.ManifestJSON, keyID, priv)
	if err != nil {
		return err
	}
	r.Signature, r.KeyID = sig, keyID
	return nil
}

// Write writes the release into dir: lists/<name>.<sha256>.txt for every
// list, config.json, and config.json.sig when signed. An existing
// config.json.sig is removed when the result is unsigned, so a stale
// signature is never left next to a new manifest. Other files in dir are
// left alone (old list files do no harm; only referenced lists are
// published).
func (r *Result) Write(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "lists"), 0o755); err != nil {
		return err
	}
	for _, bl := range r.Lists {
		if err := writeFileAtomic(filepath.Join(dir, filepath.FromSlash(bl.Ref)), bl.Data); err != nil {
			return err
		}
	}
	sigPath := filepath.Join(dir, SignatureName)
	if r.Signature == nil {
		if err := os.Remove(sigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writeFileAtomic(filepath.Join(dir, ManifestName), r.ManifestJSON); err != nil {
		return err
	}
	if r.Signature != nil {
		return writeFileAtomic(sigPath, r.Signature)
	}
	return nil
}

// writeFileAtomic writes data to path through a temporary file in the same
// directory and a rename, with mode 0644.
func writeFileAtomic(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SafeListOverlaps warns for each deny-list prefix that overlaps a safe-list
// source (decision D12: the safe list wins for the overlap, so the deny
// entry is partly ineffective). Like the agent's check it is port-agnostic.
// At most 50 warnings are returned, plus a final count of the rest.
func SafeListOverlaps(m *config.Manifest, byName map[string]lists.List, safe []config.SafeEntry) []string {
	if m.Filter == nil || len(safe) == 0 {
		return nil
	}
	type sp struct {
		entry string
		p     netip.Prefix
	}
	var safes []sp
	for _, e := range safe {
		for _, src := range e.Sources {
			if p, ok := parsePrefix(src); ok {
				safes = append(safes, sp{e.Name, p})
			}
		}
	}
	deny := map[string]bool{}
	for _, p := range m.Filter.Policies {
		for _, d := range p.Deny {
			deny[d] = true
		}
	}
	var out []string
	more := 0
	for _, name := range sortedKeys(deny) {
		l := byName[name]
		for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
			for _, p := range fam {
				for _, s := range safes {
					if !p.Overlaps(s.p) {
						continue
					}
					if len(out) >= maxOverlapWarnings {
						more++
						continue
					}
					out = append(out, fmt.Sprintf("deny list %q entry %s overlaps safe-list entry %q (%s); the safe list wins for the overlap",
						name, p, s.entry, s.p))
				}
			}
		}
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("%d more safe-list overlaps not shown", more))
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// SizeChanges warns for each list present in both prev and cur whose prefix
// count changed by more than maxPercent percent (either direction).
// maxPercent <= 0 disables the check. A list that was empty before is
// reported when it is no longer empty.
func SizeChanges(prev, cur map[string]lists.List, maxPercent int) []string {
	if maxPercent <= 0 {
		return nil
	}
	var out []string
	for _, name := range sortedKeys(cur) {
		old, ok := prev[name]
		if !ok {
			continue
		}
		a, b := old.Len(), cur[name].Len()
		switch {
		case abs(b-a) < config.MinSizeChangeEntries:
		case a == 0:
			out = append(out, fmt.Sprintf("list %q: size changed from 0 to %d entries", name, b))
		default:
			pct := abs(b-a) * 100 / a
			if pct > maxPercent {
				out = append(out, fmt.Sprintf("list %q: size changed by %d%% (%d -> %d entries), more than the %d%% threshold",
					name, pct, a, b, maxPercent))
			}
		}
	}
	return out
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// projectErr maps manifest validation errors (paths under "filter.") to
// project file paths.
func projectErr(err error) error {
	var fes config.Errors
	var fe *config.FieldError
	switch {
	case errors.As(err, &fes):
		out := make(config.Errors, len(fes))
		for i, e := range fes {
			out[i] = &config.FieldError{Path: projectPath(e.Path), Msg: e.Msg, Err: e.Err}
		}
		return out
	case errors.As(err, &fe):
		return &config.FieldError{Path: projectPath(fe.Path), Msg: fe.Msg, Err: fe.Err}
	}
	return fmt.Errorf("%s: %w", ProjectFile, err)
}

func projectPath(p string) string {
	return ProjectFile + ": " + strings.TrimPrefix(p, "filter.")
}

func projectWarning(w string) string {
	if strings.HasPrefix(w, "filter.") {
		return ProjectFile + ": " + strings.TrimPrefix(w, "filter.")
	}
	return ProjectFile + ": " + w
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// allowListsExpire warns about allow_listed policies whose allow lists hold
// only expiring entries: once the last one expires the policy blocks all
// access to its ports (the agent then rejects new releases with that list
// as empty, but keeps enforcing the last one it applied).
func allowListsExpire(m *config.Manifest, byName map[string]lists.List) []string {
	var out []string
	for _, p := range m.Filter.Policies {
		if p.Mode != config.PolicyAllowListed {
			continue
		}
		total, permanent := 0, 0
		var last time.Time
		for _, ln := range p.Allow {
			l := byName[ln]
			total += l.Len()
			permanent += l.Len() - len(l.Expires)
			for _, t := range l.Expires {
				if t.After(last) {
					last = t
				}
			}
		}
		if total > 0 && permanent == 0 {
			out = append(out, fmt.Sprintf("policy %q: every entry of its allow lists expires; after %s the policy blocks all access to its ports",
				p.Name, last.UTC().Format(time.RFC3339)))
		}
	}
	return out
}
