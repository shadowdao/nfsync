package config

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	shaA = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
	shaB = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// manifestJSON builds a manifest with the given filter.policies and
// filter.lists JSON fragments.
func manifestJSON(policies, lists string) []byte {
	return []byte(`{"schema_version":1,"version":7,"environment":"prod","expires":"2030-01-01T00:00:00Z",` +
		`"filter":{"policies":[` + policies + `],"lists":{` + lists + `}}}`)
}

const (
	listA = `"a":{"ref":"lists/a.txt","sha256":"` + shaA + `"}`
	listB = `"b":{"ref":"lists/b.txt","sha256":"` + shaB + `"}`
)

// wantErrs asserts that err contains every substring in want, and that it
// is nil when want is empty.
func wantErrs(t *testing.T, err error, want []string) {
	t.Helper()
	if len(want) == 0 {
		if err != nil {
			t.Fatalf("unexpected error:\n%v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("expected errors %q, got nil", want)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error does not contain %q:\n%v", w, err)
		}
	}
}

func TestParseManifestValid(t *testing.T) {
	m, err := ParseManifest(readTestdata(t, "manifest_valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != 142 || m.Environment != "prod" || len(m.Filter.Policies) != 2 || len(m.Filter.Lists) != 4 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	admin := m.Filter.Policies[1]
	if got := admin.Ports.TCP[1]; got != (PortRange{9000, 9010}) {
		t.Errorf("tcp[1] = %v", got)
	}
	if m.Filter.Policies[0].MaxStaleness.Duration != 24*time.Hour {
		t.Errorf("max_staleness = %v", m.Filter.Policies[0].MaxStaleness)
	}
	warns, err := ValidateManifest(m, ValidateOptions{Environment: "prod", Now: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) != 0 {
		t.Errorf("unexpected warnings: %q", warns)
	}
}

func TestParseManifestErrors(t *testing.T) {
	tests := []struct {
		name     string
		in       []byte
		want     []string
		sentinel error
	}{
		{
			name: "unknown fields at several depths",
			in:   readTestdata(t, "manifest_unknown_fields.json"),
			want: []string{
				"comment: unknown field",
				`filter.policies[1].ports.sctp: unknown field`,
				`filter.policies[1].modee: unknown field (did you mean "mode"?)`,
				`filter.policies[1].revocation.max_kill: unknown field (did you mean "max_kills"?)`,
				`filter.lists.bad.sha512: unknown field`,
				`filter.policies[1].mode: required field missing`,
			},
			sentinel: ErrUnknownField,
		},
		{
			name: "safe list override attempts",
			in:   readTestdata(t, "manifest_safe_list.json"),
			want: []string{
				`safe_list: remote config cannot modify local guardrails: "safe_list" is local-only`,
				`allow_fail_open: remote config cannot modify local guardrails`,
				`filter.policies[0].default_inbound: remote config cannot modify local guardrails`,
				`filter.extra.safe_list: remote config cannot modify local guardrails`,
				`filter.extra: unknown field`,
			},
			sentinel: ErrLocalOnly,
		},
		{
			name: "list named like a guardrail",
			in:   manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"deny_listed","deny":["safe_list"]}`, `"safe_list":{"ref":"x","sha256":"`+shaA+`"}`),
			want: []string{`filter.lists.safe_list: remote config cannot modify local guardrails`},
		},
		{
			name:     "newer schema_version",
			in:       readTestdata(t, "manifest_newer_schema.json"),
			want:     []string{"schema_version: unsupported schema_version 2: this build supports 1 to 1"},
			sentinel: ErrSchemaVersion,
		},
		{
			name:     "schema_version zero",
			in:       []byte(`{"schema_version":0,"version":1,"environment":"p","expires":"2030-01-01T00:00:00Z"}`),
			want:     []string{"schema_version: unsupported schema_version 0"},
			sentinel: ErrSchemaVersion,
		},
		{
			name: "missing required top-level fields",
			in:   []byte(`{"schema_version":1}`),
			want: []string{"version: required field missing", "environment: required field missing", "expires: required field missing"},
		},
		{
			name: "wrong types",
			in: []byte(`{"schema_version":"1","version":-1,"environment":5,"expires":"tomorrow",` +
				`"filter":{"policies":{},"lists":[]}}`),
			want: []string{
				"schema_version: must be an integer, got a string",
				"version: must be a non-negative integer, got -1",
				"environment: must be a string, got a number",
				`expires: invalid RFC 3339 timestamp "tomorrow"`,
				"filter.policies: must be an array, got an object",
				"filter.lists: must be an object, got an array",
			},
		},
		{
			name: "bad ports and durations",
			in: manifestJSON(`{"name":"w","ports":{"tcp":[0,"443-80",70000,true]},"mode":"deny_listed","max_staleness":"1 day"}`,
				listA),
			want: []string{
				`filter.policies[0].ports.tcp[0]: invalid port "0"`,
				`filter.policies[0].ports.tcp[1]: port range "443-80" is reversed`,
				`filter.policies[0].ports.tcp[2]: invalid port "70000"`,
				`filter.policies[0].ports.tcp[3]: must be a port number or a "from-to" string, got a boolean`,
				`filter.policies[0].max_staleness: invalid duration "1 day"`,
			},
		},
		{
			name: "duplicate key",
			in:   []byte(`{"schema_version":1,"version":1,"version":2,"environment":"p","expires":"2030-01-01T00:00:00Z"}`),
			want: []string{"version: duplicate key"},
		},
		{
			name: "case-mismatched key is unknown",
			in:   []byte(`{"schema_version":1,"Version":1,"environment":"p","expires":"2030-01-01T00:00:00Z"}`),
			want: []string{`Version: unknown field (did you mean "version"?)`, "version: required field missing"},
		},
		{
			name: "null",
			in:   []byte(`{"schema_version":1,"version":1,"environment":"p","expires":"2030-01-01T00:00:00Z","filter":null}`),
			want: []string{"filter: must not be null"},
		},
		{
			name: "syntax error with position",
			in:   []byte("{\n  \"schema_version\": 1,\n  \"version\": 1 2\n}"),
			want: []string{"line 3, column", "invalid JSON"},
		},
		{
			name: "JSONC rejected by strict parser",
			in:   []byte("{\"schema_version\":1, // c\n}"),
			want: []string{"invalid JSON"},
		},
		{
			name: "trailing data",
			in:   []byte(`{"schema_version":1,"version":1,"environment":"p","expires":"2030-01-01T00:00:00Z"} {}`),
			want: []string{"unexpected data after the top-level value"},
		},
		{
			name: "not an object",
			in:   []byte(`[]`),
			want: []string{"manifest must be a JSON object"},
		},
		{
			name: "odd key quoting in path",
			in:   manifestJSON(``, `"a b":{"ref":"x","sha256":"`+shaA+`","x.y":1}`),
			want: []string{`filter.lists["a b"]["x.y"]: unknown field`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := ParseManifest(tc.in)
			if m != nil {
				t.Errorf("expected nil manifest on error")
			}
			wantErrs(t, err, tc.want)
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is(err, %v) = false", tc.sentinel)
			}
		})
	}
}

func TestErrorsCarryPaths(t *testing.T) {
	_, err := ParseManifest(readTestdata(t, "manifest_unknown_fields.json"))
	var es Errors
	if !errors.As(err, &es) {
		t.Fatalf("want Errors, got %T", err)
	}
	for _, e := range es {
		if e.Path == "" {
			t.Errorf("error without path: %v", e)
		}
	}
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Path != "comment" {
		t.Errorf("errors.As FieldError: %v", fe)
	}
}

func TestParseManifestJSONC(t *testing.T) {
	want, err := ParseManifest(readTestdata(t, "manifest_valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseManifestJSONC(readTestdata(t, "manifest_valid.jsonc"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("JSONC manifest differs from JSON manifest:\n got %+v\nwant %+v", got, want)
	}
	if _, err := ParseManifest(readTestdata(t, "manifest_valid.jsonc")); err == nil {
		t.Error("strict ParseManifest accepted JSONC")
	}
}

func TestValidateManifest(t *testing.T) {
	deny := func(name, ports, lists string) string {
		return `{"name":"` + name + `","ports":` + ports + `,"mode":"deny_listed","deny":[` + lists + `]}`
	}
	tests := []struct {
		name      string
		in        []byte
		opts      ValidateOptions
		want      []string
		wantWarns []string
		sentinel  error
	}{
		{
			name: "ok",
			in:   manifestJSON(deny("web", `{"tcp":[443]}`, `"a"`), listA),
		},
		{
			name: "missing lists",
			in:   manifestJSON(`{"name":"adm","ports":{"tcp":[22]},"mode":"allow_listed","allow":["nope"],"deny":["a","gone"]}`, listA),
			want: []string{
				`filter.policies[0].allow[0]: list "nope" is not defined in filter.lists`,
				`filter.policies[0].deny[1]: list "gone" is not defined in filter.lists`,
			},
		},
		{
			name: "duplicate policy names",
			in:   manifestJSON(deny("web", `{"tcp":[80]}`, `"a"`)+","+deny("web", `{"tcp":[443]}`, `"a"`), listA),
			want: []string{`filter.policies[1].name: duplicate policy name "web" (also filter.policies[0])`},
		},
		{
			name: "invalid names",
			in:   manifestJSON(deny("Web Server", `{"tcp":[80]}`, `"a"`)+","+deny(strings.Repeat("x", 33), `{"tcp":[81]}`, `"a"`), listA+`,"9lives":{"ref":"x","sha256":"`+shaA+`"}`),
			want: []string{
				`filter.policies[0].name: invalid policy name "Web Server"`,
				`filter.policies[1].name: invalid policy name`,
				`filter.lists.9lives: invalid list name "9lives"`,
			},
		},
		{
			name: "overlapping ports across policies",
			in: manifestJSON(deny("web", `{"tcp":[80,"8000-8100"]}`, `"a"`)+","+
				deny("api", `{"tcp":["8080-8090"],"udp":[80]}`, `"a"`), listA),
			want: []string{`filter.policies[1].ports.tcp[0]: tcp port 8080-8090 overlaps filter.policies[0].ports.tcp[1] (8000-8100) claimed by policy "web"`},
		},
		{
			name: "same port twice in one policy",
			in:   manifestJSON(deny("web", `{"tcp":[443,"400-500"]}`, `"a"`), listA),
			want: []string{`filter.policies[0].ports.tcp[1]: tcp port 400-500 overlaps filter.policies[0].ports.tcp[0] (443) claimed by the same policy`},
		},
		{
			name: "tcp and udp same number is fine",
			in:   manifestJSON(deny("dns", `{"tcp":[53]}`, `"a"`)+","+deny("dnsu", `{"udp":[53]}`, `"a"`), listA),
		},
		{
			name: "no ports",
			in:   manifestJSON(deny("web", `{}`, `"a"`), listA),
			want: []string{"filter.policies[0].ports: at least one tcp or udp port is required"},
		},
		{
			name: "allow_listed without allow lists",
			in:   manifestJSON(`{"name":"adm","ports":{"tcp":[22]},"mode":"allow_listed","deny":["a"]}`, listA),
			want: []string{"filter.policies[0].allow: allow_listed policy needs at least one allow list"},
		},
		{
			name: "bad enums and values",
			in: manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"block","on_failure":"maybe","max_staleness":"0s",`+
				`"revocation":{"methods":["rules","dns","rules"],"max_kills":-1}}`, listA),
			want: []string{
				`filter.policies[0].mode: invalid mode "block"`,
				`filter.policies[0].on_failure: invalid value "maybe"`,
				`filter.policies[0].max_staleness: must be a positive duration`,
				`filter.policies[0].revocation.methods[1]: invalid method "dns"`,
				`filter.policies[0].revocation.methods[2]: method "rules" listed twice`,
				`filter.policies[0].revocation.max_kills: must not be negative`,
			},
		},
		{
			name:     "fail-open not permitted locally",
			in:       manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"deny_listed","deny":["a"],"on_failure":"open"}`, listA),
			want:     []string{`filter.policies[0].on_failure: "open" requested but the agent does not permit fail-open`},
			sentinel: ErrLocalOnly,
		},
		{
			name: "closed_new needs no local permission",
			in:   manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"deny_listed","deny":["a"],"on_failure":"closed_new","max_staleness":"1h"}`, listA),
		},
		{
			name:      "fail-open permitted is a warning",
			in:        manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"deny_listed","deny":["a"],"on_failure":"open"}`, listA),
			opts:      ValidateOptions{AllowFailOpen: true},
			wantWarns: []string{"filter.policies[0].on_failure: fail-open requested"},
		},
		{
			name: "list refs and hashes",
			in: manifestJSON(deny("w", `{"tcp":[1]}`, `"a","b","c","d","e"`),
				`"a":{"ref":"","sha256":"`+strings.ToUpper(shaA)+`"},`+
					`"b":{"ref":"/etc/passwd","sha256":"abc"},`+
					`"c":{"ref":"lists/../../x","sha256":"`+shaA+`"},`+
					`"d":{"ref":"https://evil/x","sha256":"`+shaA+`"},`+
					`"e":{"ref":"lists\\x","sha256":"`+shaA+`"}`),
			want: []string{
				"filter.lists.a.ref: must not be empty",
				"filter.lists.a.sha256: must be 64 lowercase hex characters",
				"filter.lists.b.ref: must be a path relative to the source base",
				"filter.lists.b.sha256: must be 64 lowercase hex characters",
				`filter.lists.c.ref: must not contain ".."`,
				"filter.lists.d.ref: must be a relative path, not a URL",
				"filter.lists.e.ref: must use forward slashes",
			},
		},
		{
			name: "environment mismatch and expiry",
			in:   manifestJSON(deny("w", `{"tcp":[1]}`, `"a"`), listA),
			opts: ValidateOptions{Environment: "staging", Now: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)},
			want: []string{
				`environment: manifest is for environment "prod", this agent is "staging"`,
				"expires: manifest expired at 2030-01-01T00:00:00Z",
			},
		},
		{
			name:      "unused list and empty deny_listed warn",
			in:        manifestJSON(`{"name":"w","ports":{"tcp":[1]},"mode":"deny_listed"}`, listA),
			wantWarns: []string{"filter.policies[0].deny: deny_listed policy has no deny lists", "filter.lists.a: list is not referenced"},
		},
		{
			name: "duplicate list reference",
			in:   manifestJSON(deny("w", `{"tcp":[1]}`, `"a","a"`), listA),
			want: []string{`filter.policies[0].deny[1]: list "a" listed twice`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := ParseManifest(tc.in)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			warns, err := ValidateManifest(m, tc.opts)
			wantErrs(t, err, tc.want)
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is(err, %v) = false", tc.sentinel)
			}
			if err != nil && len(tc.want) > 1 {
				if n := len(err.(Errors)); n < len(tc.want) {
					t.Errorf("got %d errors, want at least %d (all errors must be reported)", n, len(tc.want))
				}
			}
			joined := strings.Join(warns, "\n")
			for _, w := range tc.wantWarns {
				if !strings.Contains(joined, w) {
					t.Errorf("warnings do not contain %q:\n%s", w, joined)
				}
			}
			if len(tc.want) == 0 && len(tc.wantWarns) == 0 && len(warns) > 0 {
				t.Errorf("unexpected warnings: %q", warns)
			}
		})
	}
}

func TestValidateListSizes(t *testing.T) {
	m, err := ParseManifest(manifestJSON(
		`{"name":"adm","ports":{"tcp":[22]},"mode":"allow_listed","allow":["a","b"]},`+
			`{"name":"web","ports":{"tcp":[443]},"mode":"deny_listed","deny":["c"]}`,
		listA+","+listB+`,"c":{"ref":"c","sha256":"`+shaA+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		sizes  map[string]int
		last   map[string]int
		shrink int
		want   []string
	}{
		{name: "ok first apply", sizes: map[string]int{"a": 10, "b": 0, "c": 0}},
		{name: "all allow lists empty", sizes: map[string]int{"a": 0, "b": 0, "c": 5},
			want: []string{`filter.policies[0].allow: allow_listed policy "adm" has only empty allow lists`}},
		{name: "empty deny list is fine", sizes: map[string]int{"a": 1, "b": 1, "c": 0}, last: map[string]int{"c": 1000}, shrink: 50},
		{name: "shrink over threshold", sizes: map[string]int{"a": 40, "b": 10, "c": 1}, last: map[string]int{"a": 100, "b": 10}, shrink: 50,
			want: []string{"filter.lists.a: allow list shrank by 60% (100 -> 40 entries), more than the 50% threshold"}},
		{name: "shrink at threshold", sizes: map[string]int{"a": 50, "b": 10, "c": 1}, last: map[string]int{"a": 100}, shrink: 50},
		{name: "shrink disabled", sizes: map[string]int{"a": 1, "b": 0, "c": 1}, last: map[string]int{"a": 100}, shrink: 0},
		{name: "unknown size", sizes: map[string]int{"a": 1, "c": 1},
			want: []string{`filter.policies[0].allow[1]: size of list "b" unknown`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wantErrs(t, ValidateListSizes(m, tc.sizes, tc.last, tc.shrink), tc.want)
		})
	}
}

func TestWarnDenyAll(t *testing.T) {
	m, err := ParseManifest(manifestJSON(
		`{"name":"adm","ports":{"tcp":[22]},"mode":"allow_listed","allow":["a"]},`+
			`{"name":"web","ports":{"tcp":[443]},"mode":"deny_listed","deny":["b","a"]}`, listA+","+listB))
	if err != nil {
		t.Fatal(err)
	}
	if w := WarnDenyAll(m, "a", false); w != nil {
		t.Errorf("no default route: got %q", w)
	}
	w := WarnDenyAll(m, "a", true)
	if len(w) != 1 || !strings.Contains(w[0], `filter.policies[1].deny[1]: deny list "a" contains 0.0.0.0/0 or ::/0`) {
		t.Errorf("got %q", w)
	}
}

func TestValidateListSizesShrinkFloor(t *testing.T) {
	m := &Manifest{Filter: &Filter{
		Policies: []Policy{{Name: "admin", Mode: PolicyAllowListed, Allow: []string{"office"}}},
		Lists:    map[string]ListRef{"office": {}},
	}}
	// 5 -> 1 is -80% but only 4 entries: allowed.
	if err := ValidateListSizes(m, map[string]int{"office": 1}, map[string]int{"office": 5}, 50); err != nil {
		t.Fatalf("small shrink rejected: %v", err)
	}
	// 100 -> 20 is -80% and 80 entries: rejected.
	if err := ValidateListSizes(m, map[string]int{"office": 20}, map[string]int{"office": 100}, 50); err == nil {
		t.Fatal("large shrink accepted")
	}
	// Emptying a small allow list is still rejected (lockout), floor or not.
	if err := ValidateListSizes(m, map[string]int{"office": 0}, map[string]int{"office": 3}, 50); err == nil {
		t.Fatal("empty allow list accepted")
	}
}
