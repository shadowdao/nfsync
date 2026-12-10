package config

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NamePattern restricts policy names, list names, safe-list entry names and
// the agent's table name. Names end up as nftables identifiers (chain and
// set names, e.g. "pol_<policy>" or "<list>_v4"), and the nft grammar wants
// identifiers that start with a letter. The 32-character cap leaves room for
// prefixes and suffixes added by the renderer.
const NamePattern = `^[a-z][a-z0-9_-]{0,31}$`

var nameRE = regexp.MustCompile(NamePattern)

// sha256Pattern is a lowercase hex SHA-256 digest.
const sha256Pattern = `^[0-9a-f]{64}$`

var sha256RE = regexp.MustCompile(sha256Pattern)

// Revocation methods (spec section 8).
const (
	RevokeRules     = "rules"
	RevokeConntrack = "conntrack"
	RevokeSockets   = "sockets"
	// RevokeProxy is local-only (agent revocation.methods): it allows the
	// built-in proxy to close established connections on its listeners.
	RevokeProxy = "proxy"
)

// localOnlyKeys are agent-config keys that must never appear in a remote
// manifest (spec section 5: "Reject any remote config that attempts to
// modify, override, or remove the safe list"; section 6: remote config can
// request fail-open but never grant it). They are rejected anywhere in the
// manifest, at any depth and also as list names, with ErrLocalOnly rather
// than a generic unknown-field error, so the author learns why.
var localOnlyKeys = map[string]bool{
	"safe_list":                true,
	"allow_fail_open":          true,
	"default_inbound":          true,
	"signing":                  true,
	"public_keys":              true,
	"force_version":            true,
	"allowlist_shrink_percent": true,
	"table_name":               true,
}

// MaxManifestSize caps a manifest (config.json). The agent downloads the
// manifest before its signature is checked, so this bounds what a hostile
// source can make it buffer; `nfsync build` refuses to write a larger one.
// Lists are separate files, so even a large proxy stanza stays far below it.
const MaxManifestSize = 16 << 20

// ParseManifest decodes a manifest strictly: plain JSON only, no unknown or
// duplicate keys at any depth, correct types, required fields present
// (schema_version, version, environment, expires, and the required fields
// of nested objects), schema_version within 1..SchemaVersion, and no
// local-only guardrail keys. Every problem is reported with its JSON path;
// the returned error is an Errors value when there is more than one.
//
// ParseManifest does not perform semantic checks; call ValidateManifest.
func ParseManifest(data []byte) (*Manifest, error) {
	root, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	if root.kind != jObject {
		return nil, &FieldError{Msg: "manifest must be a JSON object, got " + root.kind.String()}
	}
	// A newer schema_version is reported alone: its unknown fields are
	// expected and would only be noise.
	if sv := root.field("schema_version"); sv != nil && sv.kind == jNumber {
		if v, err := strconv.ParseInt(sv.num.String(), 10, 64); err == nil && (v > SchemaVersion || v < 1) {
			return nil, &FieldError{
				Path: "schema_version",
				Msg:  fmt.Sprintf("%v %d: this build supports 1 to %d (upgrade nfsync to read newer manifests)", ErrSchemaVersion, v, SchemaVersion),
				Err:  ErrSchemaVersion,
			}
		}
	}

	w := &walker{skipKeys: localOnlyKeys}
	findLocalOnly(root, "", &w.errs)
	var m Manifest
	w.walk(root, reflectTypeOfManifest, "")
	if len(w.errs) > 0 {
		return nil, w.errs
	}
	if err := unmarshalStrict(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// ParseManifestJSONC is ParseManifest for JSONC input (comments, trailing
// commas). For offline tools only; the agent must use ParseManifest.
func ParseManifestJSONC(data []byte) (*Manifest, error) {
	clean, err := StripJSONC(data)
	if err != nil {
		return nil, err
	}
	return ParseManifest(clean)
}

func findLocalOnly(n *jnode, p string, errs *Errors) {
	switch n.kind {
	case jObject:
		for i, k := range n.keys {
			kp := joinKey(p, k)
			if localOnlyKeys[k] {
				errs.addf(kp, ErrLocalOnly, "%v: %q is local-only agent configuration and cannot appear in a manifest", ErrLocalOnly, k)
				continue
			}
			findLocalOnly(n.vals[i], kp, errs)
		}
	case jArray:
		for i, item := range n.items {
			findLocalOnly(item, joinIndex(p, i), errs)
		}
	}
}

// ValidateOptions tunes ValidateManifest.
type ValidateOptions struct {
	// Environment, if non-empty, must equal the manifest's environment (D5).
	Environment string
	// Now, if non-zero, rejects a manifest whose expires is not after Now.
	Now time.Time
	// AllowFailOpen mirrors the agent's allow_fail_open. When false, a policy
	// requesting on_failure "open" is rejected (spec sections 6 and 16).
	// Offline tools that do not know the target agent set it to true and get
	// a warning instead.
	AllowFailOpen bool
}

// ValidateManifest runs the semantic checks of spec section 5 and D11 that
// the schema cannot express. It returns all errors (as Errors, each with a
// JSON path) and non-fatal warnings.
//
// Checks: environment non-empty (and matching opts.Environment), expiry,
// policy and list names match NamePattern, policy names unique, valid mode,
// allow_listed has at least one allow list, every referenced list exists,
// no list repeated within allow or deny, at least one port per policy, no
// two policies (or two entries of one policy) claim the same protocol/port
// including overlapping ranges, on_failure values (and fail-open permission),
// max_staleness positive, revocation methods and max_kills, list sha256 is 64
// lowercase hex, list ref is a non-empty relative path without "..", and the
// proxy stanza (see validateProxy: names, ports, backend and list
// references, server address syntax, tcp-only listeners, timeouts, and the
// listeners' max_connections, on_failure, max_staleness and revocation).
//
// Checks that need list contents are in ValidateListSizes and WarnDenyAll.
func ValidateManifest(m *Manifest, opts ValidateOptions) (warnings []string, err error) {
	var errs Errors
	if strings.TrimSpace(m.Environment) == "" {
		errs.add("environment", "must not be empty", nil)
	} else if opts.Environment != "" && m.Environment != opts.Environment {
		errs.addf("environment", nil, "manifest is for environment %q, this agent is %q", m.Environment, opts.Environment)
	}
	if m.Expires.IsZero() {
		errs.add("expires", "must be set", nil)
	} else if !opts.Now.IsZero() && !m.Expires.After(opts.Now) {
		errs.addf("expires", nil, "manifest expired at %s", m.Expires.Format(time.RFC3339))
	}

	used := map[string]bool{}
	warnings = append(warnings, validateProxy(m, opts, used, &errs)...)

	f := m.Filter
	if f == nil {
		warnings = append(warnings, "filter: no filter stanza; only the safe list and essentials will be enforced")
		return warnings, errs.err()
	}
	if len(f.Policies) == 0 {
		warnings = append(warnings, "filter.policies: no policies defined")
	}

	names := map[string]int{}
	type claim struct {
		r      PortRange
		path   string
		policy string
	}
	claims := map[string][]claim{} // proto -> claims

	for i, p := range f.Policies {
		pp := joinIndex("filter.policies", i)
		if !nameRE.MatchString(p.Name) {
			errs.addf(pp+".name", nil, "invalid policy name %q: must match %s", p.Name, NamePattern)
		} else if j, dup := names[p.Name]; dup {
			errs.addf(pp+".name", nil, "duplicate policy name %q (also filter.policies[%d])", p.Name, j)
		} else {
			names[p.Name] = i
		}

		switch p.Mode {
		case PolicyAllowListed:
			if len(p.Allow) == 0 {
				errs.add(pp+".allow", "allow_listed policy needs at least one allow list (otherwise it blocks everyone)", nil)
			}
		case PolicyDenyListed:
			if len(p.Deny) == 0 {
				warnings = append(warnings, pp+".deny: deny_listed policy has no deny lists and filters nothing")
			}
		default:
			errs.addf(pp+".mode", nil, "invalid mode %q: must be %q or %q", p.Mode, PolicyAllowListed, PolicyDenyListed)
		}

		for _, ref := range []struct {
			field string
			names []string
		}{{"allow", p.Allow}, {"deny", p.Deny}} {
			seen := map[string]bool{}
			for k, ln := range ref.names {
				lp := joinIndex(pp+"."+ref.field, k)
				if seen[ln] {
					errs.addf(lp, nil, "list %q listed twice", ln)
					continue
				}
				seen[ln] = true
				used[ln] = true
				if _, ok := f.Lists[ln]; !ok {
					errs.addf(lp, nil, "list %q is not defined in filter.lists", ln)
				}
			}
		}

		if len(p.Ports.TCP) == 0 && len(p.Ports.UDP) == 0 {
			errs.add(pp+".ports", "at least one tcp or udp port is required", nil)
		}
		for _, pr := range []struct {
			proto  string
			ranges []PortRange
		}{{"tcp", p.Ports.TCP}, {"udp", p.Ports.UDP}} {
			for k, r := range pr.ranges {
				rp := joinIndex(pp+".ports."+pr.proto, k)
				if r.From == 0 || r.To < r.From {
					errs.addf(rp, nil, "invalid port range %s", r)
					continue
				}
				for _, c := range claims[pr.proto] {
					if r.From <= c.r.To && c.r.From <= r.To {
						who := "the same policy"
						if c.policy != p.Name {
							who = fmt.Sprintf("policy %q", c.policy)
						}
						errs.addf(rp, nil, "%s port %s overlaps %s (%s) claimed by %s; each port may belong to one policy only",
							pr.proto, r, c.path, c.r, who)
					}
				}
				claims[pr.proto] = append(claims[pr.proto], claim{r, rp, p.Name})
			}
		}

		switch p.OnFailure {
		case "", FailClosed, FailClosedNew:
		case FailOpen:
			if opts.AllowFailOpen {
				warnings = append(warnings, pp+".on_failure: fail-open requested; honored only by agents with allow_fail_open: true")
			} else {
				errs.add(pp+".on_failure", `"open" requested but the agent does not permit fail-open (local allow_fail_open is false)`, ErrLocalOnly)
			}
		default:
			errs.addf(pp+".on_failure", nil, "invalid value %q: must be %q, %q or %q", p.OnFailure, FailClosed, FailClosedNew, FailOpen)
		}

		if p.MaxStaleness != nil && p.MaxStaleness.Duration <= 0 {
			errs.add(pp+".max_staleness", "must be a positive duration", nil)
		}

		if rv := p.Revocation; rv != nil {
			seen := map[string]bool{}
			for k, meth := range rv.Methods {
				mp := joinIndex(pp+".revocation.methods", k)
				switch meth {
				case RevokeRules, RevokeConntrack, RevokeSockets:
				default:
					errs.addf(mp, nil, "invalid method %q: must be one of %q, %q, %q", meth, RevokeRules, RevokeConntrack, RevokeSockets)
					continue
				}
				if seen[meth] {
					errs.addf(mp, nil, "method %q listed twice", meth)
				}
				seen[meth] = true
			}
			if rv.MaxKills < 0 {
				errs.add(pp+".revocation.max_kills", "must not be negative", nil)
			}
		}
	}

	for _, ln := range sortedKeys(f.Lists) {
		l := f.Lists[ln]
		lp := joinKey("filter.lists", ln)
		if !nameRE.MatchString(ln) {
			errs.addf(lp, nil, "invalid list name %q: must match %s", ln, NamePattern)
		}
		if !sha256RE.MatchString(l.SHA256) {
			errs.add(lp+".sha256", "must be 64 lowercase hex characters", nil)
		}
		if msg := checkRef(l.Ref); msg != "" {
			errs.add(lp+".ref", msg, nil)
		}
		if !used[ln] {
			warnings = append(warnings, lp+": list is not referenced by any policy or proxy listener")
		}
	}
	return warnings, errs.err()
}

func checkRef(ref string) string {
	switch {
	case strings.TrimSpace(ref) == "":
		return "must not be empty"
	case strings.Contains(ref, `\`):
		return "must use forward slashes"
	case path.IsAbs(ref):
		return "must be a path relative to the source base"
	case strings.Contains(ref, "://"):
		return "must be a relative path, not a URL (use \"source\" to override the location)"
	}
	if slices.Contains(strings.Split(ref, "/"), "..") {
		return `must not contain ".."`
	}
	return ""
}

// ValidateListSizes runs the checks of spec section 5 that need list
// contents. sizes maps list name to its entry count in the candidate
// manifest; last maps list name to its entry count in the last applied
// manifest (nil or missing entries on first apply).
//
//   - An allow_listed policy whose allow lists are all empty is rejected
//     (it would lock everyone out of its ports).
//   - A proxy listener whose allow lists are all empty is rejected (the
//     proxy would reject every client).
//   - A list used as an allow list by any policy or listener that shrinks
//     by more than shrinkPercent percent versus last applied is rejected.
//     shrinkPercent 0 disables the check. Lists only used for deny are not
//     checked.
//
// A list referenced by a policy but missing from sizes is an error. Callers
// that want an explicit override simply do not call this function.
// MinSizeChangeEntries is the smallest absolute change in a list's entry
// count that the percentage-based size checks consider. Small lists change
// by large percentages routinely (1 -> 2 entries is +100%), so a change must
// exceed both the percentage threshold and this many entries.
const MinSizeChangeEntries = 10

func ValidateListSizes(m *Manifest, sizes map[string]int, last map[string]int, shrinkPercent int) error {
	if m.Filter == nil {
		return nil
	}
	var errs Errors
	allowLists := map[string]bool{}
	for i, p := range m.Filter.Policies {
		total, known := 0, true
		for k, ln := range p.Allow {
			allowLists[ln] = true
			n, ok := sizes[ln]
			if !ok {
				errs.addf(joinIndex(joinIndex("filter.policies", i)+".allow", k), nil, "size of list %q unknown", ln)
				known = false
				continue
			}
			total += n
		}
		if p.Mode == PolicyAllowListed && known && total == 0 {
			errs.addf(joinIndex("filter.policies", i)+".allow", nil,
				"allow_listed policy %q has only empty allow lists; this would block all access to its ports", p.Name)
		}
	}
	if m.Proxy != nil {
		for i, l := range m.Proxy.Listeners {
			if len(l.Allow) == 0 {
				continue
			}
			total, known := 0, true
			for _, ln := range l.Allow {
				allowLists[ln] = true
				n, ok := sizes[ln]
				if !ok {
					known = false
					continue
				}
				total += n
			}
			if known && total == 0 {
				errs.addf(joinIndex("proxy.listeners", i)+".allow", nil,
					"listener %q has only empty allow lists; the proxy would reject every client", l.Name)
			}
		}
	}
	if shrinkPercent > 0 {
		for _, ln := range sortedKeys(allowLists) {
			prev, ok := last[ln]
			cur, ok2 := sizes[ln]
			if !ok || !ok2 || prev <= 0 || cur >= prev || prev-cur < MinSizeChangeEntries {
				continue
			}
			if pct := (prev - cur) * 100 / prev; pct > shrinkPercent {
				errs.addf(joinKey("filter.lists", ln), nil,
					"allow list shrank by %d%% (%d -> %d entries), more than the %d%% threshold", pct, prev, cur, shrinkPercent)
			}
		}
	}
	return errs.err()
}

// WarnDenyAll returns a warning for each policy that uses list as a deny
// list when the list contains a default route (0.0.0.0/0 or ::/0), which
// blocks every client of the policy's ports. It returns nil otherwise.
func WarnDenyAll(m *Manifest, list string, containsDefaultRoute bool) []string {
	if !containsDefaultRoute || m.Filter == nil {
		return nil
	}
	var out []string
	for i, p := range m.Filter.Policies {
		for k, ln := range p.Deny {
			if ln == list {
				out = append(out, fmt.Sprintf("%s: deny list %q contains 0.0.0.0/0 or ::/0 and blocks every client of policy %q",
					joinIndex(joinIndex("filter.policies", i)+".deny", k), list, p.Name))
			}
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
