package build

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/sign"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

const testProject = `{
  // JSONC is fine in the project file.
  "environment": "prod",
  "expires_in": "48h",
  "policies": [
    {"name": "public-web", "ports": {"tcp": [80, 443]}, "mode": "deny_listed", "deny": ["abuse"]},
    {"name": "admin", "ports": {"tcp": [8443], "udp": ["60000-61000"]}, "mode": "allow_listed",
     "allow": ["office-vpn"], "deny": ["abuse"], "on_failure": "closed", "max_staleness": "24h"},
  ],
  "lists": {
    "office-vpn": {"file": "lists/office-vpn.txt"},
    "abuse": {"file": "feeds/abuse.txt", "source": "s3://shared-feeds/nfsync/"},
  },
}
`

// writeProject creates a project directory with the given project file and
// list files (path -> content).
func writeProject(t *testing.T, project string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, ProjectFile), project)
	for p, c := range files {
		write(t, filepath.Join(dir, p), c)
	}
	return dir
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func defaultFiles() map[string]string {
	return map[string]string{
		"lists/office-vpn.txt": "# office\n203.0.113.0/25\n203.0.113.128/25   # merged with the line above\n198.51.100.7\n2001:db8::/32\n198.51.100.7\n",
		"feeds/abuse.txt":      "192.0.2.0/24\n10.0.0.0/8\n",
	}
}

func mustBuild(t *testing.T, dir string, o Options) *Result {
	t.Helper()
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	if o.Now.IsZero() {
		o.Now = testNow
	}
	res, err := Build(dir, p, o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestParseProjectErrors(t *testing.T) {
	tests := []struct {
		name, doc string
		want      []string
	}{
		{"unknown field", `{"environment":"prod","policies":[{"name":"a","ports":{"tcp":[1]},"modee":"deny_listed"}],"lists":{}}`,
			[]string{`policies[0].modee: unknown field (did you mean "mode"?)`, "policies[0].mode: required field missing"}},
		{"missing", `{"policies":[]}`, []string{"environment: required field missing", "lists: required field missing"}},
		{"types", `{"environment":1,"policies":[],"lists":{"x":{"file":true}},"expires_in":"soon"}`,
			[]string{"environment: must be a string", "lists.x.file: must be a string", `expires_in: invalid duration "soon"`}},
		{"list fields", `{"environment":"p","policies":[],"lists":{"x":{"file":""},"y":{"file":"a","source":"ftp://x/"},"z":{"file":"a","source":"rel/dir"}}}`,
			[]string{"lists.x.file: must not be empty", "lists.y.source: scheme must be", "lists.z.source: a local list source must be an absolute path"}},
		{"syntax", "{\n  \"environment\": \"p\",\n  \"policies\": [\n}", []string{"line 4, column 2: invalid JSON"}},
		{"duplicate", `{"environment":"p","environment":"q","policies":[],"lists":{}}`, []string{"environment: duplicate key"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseProject([]byte(tc.doc))
			if err == nil {
				t.Fatal("no error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}

	p, err := ParseProject([]byte(testProject))
	if err != nil {
		t.Fatal(err)
	}
	if p.Expiry() != 48*time.Hour || len(p.Policies) != 2 || p.Lists["abuse"].Source != "s3://shared-feeds/nfsync/" {
		t.Fatalf("parsed: %+v", p)
	}
	if (&Project{}).Expiry() != DefaultExpiresIn {
		t.Fatal("default expiry")
	}
}

func TestLoadProjectPrefixesPath(t *testing.T) {
	dir := writeProject(t, `{"environment":"p","policies":[],"lists":{},"bogus":1}`, nil)
	_, err := LoadProject(dir)
	want := filepath.Join(dir, ProjectFile) + ": bogus: unknown field"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestBuildOutput(t *testing.T) {
	dir := writeProject(t, testProject, defaultFiles())
	res := mustBuild(t, dir, Options{Version: 7})
	m := res.Manifest
	if m.Version != 7 || m.Environment != "prod" || !m.Expires.Equal(testNow.Add(48*time.Hour)) || m.SchemaVersion != 1 {
		t.Fatalf("manifest header: %+v", m)
	}
	vpn := res.Lists[1]
	if vpn.Name != "office-vpn" || string(vpn.Data) != "198.51.100.7/32\n203.0.113.0/24\n2001:db8::/32\n" {
		t.Fatalf("office-vpn: %+v %q", vpn, vpn.Data)
	}
	if vpn.SHA256 != lists.SHA256Hex(vpn.Data) || vpn.Ref != "lists/office-vpn."+vpn.SHA256+".txt" {
		t.Fatalf("ref: %+v", vpn)
	}
	if ref := m.Filter.Lists["abuse"]; ref.Source != "s3://shared-feeds/nfsync/" {
		t.Fatalf("source not copied: %+v", ref)
	}
	// What build writes must be accepted by the agent's strict parser.
	pm, err := config.ParseManifest(res.ManifestJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.ValidateManifest(pm, config.ValidateOptions{Environment: "prod", Now: testNow}); err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", res.Warnings)
	}

	out := t.TempDir()
	if err := res.Write(out); err != nil {
		t.Fatal(err)
	}
	for _, bl := range res.Lists {
		got, err := os.ReadFile(filepath.Join(out, bl.Ref))
		if err != nil || !bytes.Equal(got, bl.Data) {
			t.Fatalf("%s: %v", bl.Ref, err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, SignatureName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unsigned build wrote a signature")
	}
	if *update {
		write(t, "testdata/build_config.json", string(res.ManifestJSON))
	}
	golden, err := os.ReadFile("testdata/build_config.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(golden, res.ManifestJSON) {
		t.Errorf("config.json differs from testdata/build_config.json (run with -update):\n%s", res.ManifestJSON)
	}
}

func TestBuildDeterministic(t *testing.T) {
	dir := writeProject(t, testProject, defaultFiles())
	priv := testKey(t)
	var outs [2]string
	for i := range outs {
		res := mustBuild(t, dir, Options{Version: 42})
		if err := res.Sign(priv, "k1"); err != nil {
			t.Fatal(err)
		}
		outs[i] = t.TempDir()
		if err := res.Write(outs[i]); err != nil {
			t.Fatal(err)
		}
	}
	a, b := readTree(t, outs[0]), readTree(t, outs[1])
	if len(a) != 4 {
		t.Fatalf("expected 4 files, got %v", a)
	}
	for k, v := range a {
		if b[k] != v {
			t.Errorf("%s differs between builds", k)
		}
	}
	// Default version is the build time.
	res := mustBuild(t, dir, Options{})
	if res.Manifest.Version != uint64(testNow.Unix()) {
		t.Fatalf("default version %d", res.Manifest.Version)
	}
	// Rewriting an unsigned build over a signed one removes the stale signature.
	if err := res.Write(outs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outs[0], SignatureName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale signature kept")
	}
}

func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[rel] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func testKey(t *testing.T) []byte {
	t.Helper()
	_, priv, err := sign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestBuildListErrors(t *testing.T) {
	files := defaultFiles()
	files["feeds/abuse.txt"] = "192.0.2.0/24\n10.0.0.1/8\nnot-an-ip\n"
	dir := writeProject(t, testProject, files)
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(dir, p, Options{Now: testNow})
	path := filepath.Join(dir, "feeds/abuse.txt")
	for _, want := range []string{path + ":2: host bits set", path + ":3: invalid address"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}
	// Lenient: host bits are masked with a warning; the bad line still fails.
	files["feeds/abuse.txt"] = "192.0.2.0/24\n10.0.0.1/8\n"
	dir = writeProject(t, testProject, files)
	res := mustBuild(t, dir, Options{Lenient: true})
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], ":2: host bits set") {
		t.Fatalf("warnings %q", res.Warnings)
	}

	// Missing list file.
	delete(files, "feeds/abuse.txt")
	dir = writeProject(t, testProject, files)
	p, _ = LoadProject(dir)
	if _, err := Build(dir, p, Options{Now: testNow}); err == nil || !strings.Contains(err.Error(), "lists.abuse.file") {
		t.Fatalf("missing file: %v", err)
	}
}

func TestBuildValidationErrorsUseProjectPaths(t *testing.T) {
	proj := `{"environment":"prod","policies":[
	  {"name":"a","ports":{"tcp":[22]},"mode":"allow_listed","allow":["nope"]},
	  {"name":"b","ports":{"tcp":[22]},"mode":"deny_listed","deny":[]}],
	  "lists":{"x":{"file":"x.txt"}}}`
	dir := writeProject(t, proj, map[string]string{"x.txt": "10.0.0.0/8\n"})
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(dir, p, Options{Now: testNow})
	for _, want := range []string{
		ProjectFile + `: policies[0].allow[0]: list "nope" is not defined in filter.lists`,
		ProjectFile + ": policies[1].ports.tcp[0]: tcp port 22 overlaps",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}

	// Empty allow list is an error (it would lock everyone out).
	proj = `{"environment":"prod","policies":[{"name":"a","ports":{"tcp":[22]},"mode":"allow_listed","allow":["x"]}],"lists":{"x":{"file":"x.txt"}}}`
	dir = writeProject(t, proj, map[string]string{"x.txt": "# nothing\n"})
	p, _ = LoadProject(dir)
	if _, err := Build(dir, p, Options{Now: testNow}); err == nil || !strings.Contains(err.Error(), "only empty allow lists") {
		t.Fatalf("empty allow list: %v", err)
	}
}

func TestBuildWarnings(t *testing.T) {
	t.Run("deny all", func(t *testing.T) {
		files := defaultFiles()
		files["feeds/abuse.txt"] = "0.0.0.0/0\n"
		res := mustBuild(t, writeProject(t, testProject, files), Options{})
		if !hasWarning(res.Warnings, `policies[0].deny[0]: deny list "abuse" contains 0.0.0.0/0`) ||
			!hasWarning(res.Warnings, `policies[1].deny[0]: deny list "abuse" contains 0.0.0.0/0`) {
			t.Fatalf("warnings %q", res.Warnings)
		}
	})
	t.Run("ipv6 deny all", func(t *testing.T) {
		files := defaultFiles()
		files["feeds/abuse.txt"] = "::/0\n"
		res := mustBuild(t, writeProject(t, testProject, files), Options{})
		if !hasWarning(res.Warnings, `contains 0.0.0.0/0 or ::/0`) {
			t.Fatalf("warnings %q", res.Warnings)
		}
	})
	t.Run("safe list overlap", func(t *testing.T) {
		safe := []config.SafeEntry{{Name: "mgmt", Proto: "tcp", Ports: []config.PortRange{{From: 22, To: 22}}, Sources: []string{"10.1.2.0/24", "192.0.2.10"}}}
		res := mustBuild(t, writeProject(t, testProject, defaultFiles()), Options{SafeList: safe})
		if len(res.Warnings) != 2 ||
			!hasWarning(res.Warnings, `deny list "abuse" entry 10.0.0.0/8 overlaps safe-list entry "mgmt" (10.1.2.0/24)`) ||
			!hasWarning(res.Warnings, `deny list "abuse" entry 192.0.2.0/24 overlaps safe-list entry "mgmt" (192.0.2.10/32)`) {
			t.Fatalf("warnings %q", res.Warnings)
		}
		// Allow lists overlapping the safe list are fine.
		safe[0].Sources = []string{"203.0.113.5"}
		if res := mustBuild(t, writeProject(t, testProject, defaultFiles()), Options{SafeList: safe}); len(res.Warnings) != 0 {
			t.Fatalf("allow-list overlap warned: %q", res.Warnings)
		}
	})
	t.Run("environment mismatch", func(t *testing.T) {
		res := mustBuild(t, writeProject(t, testProject, defaultFiles()), Options{AgentEnvironment: "staging"})
		if !hasWarning(res.Warnings, `project is for "prod" but the agent config is for "staging"`) {
			t.Fatalf("warnings %q", res.Warnings)
		}
	})
	t.Run("unused list and fail-open", func(t *testing.T) {
		proj := `{"environment":"prod","policies":[{"name":"a","ports":{"tcp":[22]},"mode":"deny_listed","deny":["x"],"on_failure":"open"}],
		  "lists":{"x":{"file":"x.txt"},"spare":{"file":"x.txt"}}}`
		res := mustBuild(t, writeProject(t, proj, map[string]string{"x.txt": "10.0.0.0/8\n"}), Options{})
		if !hasWarning(res.Warnings, ProjectFile+": lists.spare: list is not referenced") ||
			!hasWarning(res.Warnings, ProjectFile+": policies[0].on_failure: fail-open requested") {
			t.Fatalf("warnings %q", res.Warnings)
		}
	})
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func TestBuildPrevious(t *testing.T) {
	dir := writeProject(t, testProject, defaultFiles())
	prevDir := t.TempDir()
	res := mustBuild(t, dir, Options{Version: 10})
	if err := res.Write(prevDir); err != nil {
		t.Fatal(err)
	}
	prev, err := LoadRelease(context.Background(), prevDir, SourceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if prev.Manifest.Version != 10 || prev.Lists["office-vpn"].Len() != 3 {
		t.Fatalf("loaded previous: %+v", prev)
	}

	p, _ := LoadProject(dir)
	for _, v := range []uint64{9, 10} {
		if _, err := Build(dir, p, Options{Version: v, Now: testNow, Previous: prev, MaxChangePercent: 50}); err == nil ||
			!strings.Contains(err.Error(), "not greater than the previous release's version 10") {
			t.Fatalf("version %d: %v", v, err)
		}
	}

	// abuse: 2 -> 5 entries (+150%), office-vpn: 3 -> 2 (-33%): large
	// percentages, but below config.MinSizeChangeEntries, so no warning.
	files := defaultFiles()
	files["feeds/abuse.txt"] = "192.0.2.0/24\n10.0.0.0/8\n172.16.0.0/12\n198.18.0.0/15\n100.64.0.0/10\n"
	files["lists/office-vpn.txt"] = "203.0.113.0/24\n2001:db8::/32\n"
	dir = writeProject(t, testProject, files)
	res = mustBuild(t, dir, Options{Version: 11, Previous: prev, MaxChangePercent: 30})
	if len(res.Warnings) != 0 {
		t.Fatalf("small-list changes warned: %q", res.Warnings)
	}

	// A location without config.json is "no previous release".
	if _, err := LoadRelease(context.Background(), t.TempDir(), SourceOptions{}); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("empty dir: %v", err)
	}
	// A tampered list is caught.
	bl := res.Lists[0]
	write(t, filepath.Join(prevDir, prev.Manifest.Filter.Lists[bl.Name].Ref), "10.9.9.9/32\n")
	if _, err := LoadRelease(context.Background(), prevDir, SourceOptions{}); err == nil || !strings.Contains(err.Error(), "does not match the manifest") {
		t.Fatalf("tampered list: %v", err)
	}
}

// hosts returns a list of n distinct, non-adjacent /32 prefixes.
func hosts(n int) lists.List {
	ps := make([]netip.Prefix, n)
	for i := range n {
		ps[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32)
	}
	return lists.Normalize(ps)
}

func TestSizeChanges(t *testing.T) {
	cases := []struct {
		old, cur, pct int
		want          string // substring of the single warning, "" = none
	}{
		{0, 0, 50, ""},
		{0, 1, 50, ""},                 // below the entry floor
		{0, 20, 50, "from 0 to 20"},    // from empty, large enough
		{2, 5, 50, ""},                 // +150% but only 3 entries
		{20, 27, 30, ""},               // +35% but only 7 entries
		{20, 35, 50, "changed by 75%"}, // both thresholds exceeded
		{40, 55, 30, "changed by 37%"}, // shrink and growth alike
		{55, 40, 30, ""},               // -27%: below 30%
		{40, 55, 50, ""},               // +37% below 50%
		{40, 10, 0, ""},                // 0 disables the check
	}
	for _, c := range cases {
		ws := SizeChanges(map[string]lists.List{"a": hosts(c.old)}, map[string]lists.List{"a": hosts(c.cur)}, c.pct)
		switch {
		case c.want == "" && len(ws) != 0:
			t.Errorf("%d -> %d at %d%%: unexpected %q", c.old, c.cur, c.pct, ws)
		case c.want != "" && (len(ws) != 1 || !strings.Contains(ws[0], c.want)):
			t.Errorf("%d -> %d at %d%%: got %q, want %q", c.old, c.cur, c.pct, ws, c.want)
		}
	}
	// A list new in this release (absent before) is not a size change.
	if ws := SizeChanges(map[string]lists.List{}, map[string]lists.List{"b": hosts(50)}, 50); len(ws) != 0 {
		t.Fatalf("new list warned: %q", ws)
	}
}
