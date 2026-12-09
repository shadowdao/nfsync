package reconcile

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/state"
)

// fakeApplier records applies; Current returns the kernel view.
type fakeApplier struct {
	kernel  *ir.Ruleset
	applies int
	fail    error
}

func (f *fakeApplier) Validate(context.Context, *ir.Ruleset) error { return nil }
func (f *fakeApplier) Apply(_ context.Context, rs *ir.Ruleset) error {
	if f.fail != nil {
		return f.fail
	}
	f.kernel = rs
	f.applies++
	return nil
}
func (f *fakeApplier) Current(context.Context) (*ir.Ruleset, error) { return f.kernel, nil }

type fixture struct {
	t       *testing.T
	srcDir  string
	priv    ed25519.PrivateKey
	cfg     *config.AgentConfig
	app     *fakeApplier
	rep     *report.Reporter
	store   *state.Store
	agent   *Agent
	proxy   *fakeProxy // nil unless a proxy-mode test sets it
	now     time.Time
	version uint64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := sign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, srcDir: t.TempDir(), priv: priv, app: &fakeApplier{},
		now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	f.cfg = &config.AgentConfig{
		Environment: "prod",
		Source:      config.SourceConfig{Type: "file", URL: f.srcDir},
		Signing:     config.SigningConfig{PublicKeys: []config.PublicKey{{KeyID: "k1", PublicKey: sign.EncodePublicKey(pub)}}},
		SafeList: []config.SafeEntry{{Name: "ssh", Proto: "tcp",
			Ports: []config.PortRange{{From: 22, To: 22}}, Sources: []string{"10.0.0.0/8"}}},
		StateDir: t.TempDir(),
	}
	config.ApplyAgentDefaults(f.cfg)
	// The rollback timer is off unless a test enables it (rollback_test.go).
	f.cfg.Rollback.Window = &config.Duration{}
	f.newAgent()
	return f
}

// newAgent builds a fresh Agent over the same state dir and kernel, as after
// a process restart.
func (f *fixture) newAgent() {
	f.t.Helper()
	k, err := sign.ParseKey("k1", f.cfg.Signing.PublicKeys[0].PublicKey)
	if err != nil {
		f.t.Fatal(err)
	}
	v, err := sign.NewVerifier([]sign.Key{k})
	if err != nil {
		f.t.Fatal(err)
	}
	st, err := state.Open(f.cfg.StateDir)
	if err != nil {
		f.t.Fatal(err)
	}
	f.store = st
	f.rep = report.New("test")
	d := Deps{Config: f.cfg, Source: file.New(f.srcDir), Applier: f.app, Store: st,
		Verifier: v, Reporter: f.rep, Now: func() time.Time { return f.now },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if f.proxy != nil { // proxy_test.go
		d.Proxy = f.proxy
	}
	f.agent = New(d)
}

func (f *fixture) writeFile(rel string, data []byte) {
	f.t.Helper()
	p := filepath.Join(f.srcDir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// publish writes lists and a signed manifest. mutate may edit the manifest
// map before signing.
func (f *fixture) publish(listData map[string]string, mutate func(m map[string]any)) {
	f.t.Helper()
	f.version++
	refs := map[string]any{}
	for name, body := range listData {
		sha := lists.SHA256Hex([]byte(body))
		ref := fmt.Sprintf("lists/%s.%s.txt", name, sha)
		f.writeFile(ref, []byte(body))
		refs[name] = map[string]any{"ref": ref, "sha256": sha}
	}
	m := map[string]any{
		"schema_version": 1,
		"version":        f.version,
		"environment":    "prod",
		"expires":        f.now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		"filter": map[string]any{
			"policies": []any{
				map[string]any{"name": "web", "ports": map[string]any{"tcp": []any{443}},
					"mode": "deny_listed", "deny": []any{"block"}, "max_staleness": "1h"},
				map[string]any{"name": "admin", "ports": map[string]any{"tcp": []any{8443}},
					"mode": "allow_listed", "allow": []any{"office"}},
			},
			"lists": refs,
		},
	}
	if mutate != nil {
		mutate(m)
	}
	data, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	sig, err := sign.Sign(data, "k1", f.priv)
	if err != nil {
		f.t.Fatal(err)
	}
	f.writeFile("config.json", data)
	f.writeFile("config.json.sig", sig)
}

var defaultLists = map[string]string{
	"block":  "192.0.2.0/24\n",
	"office": "198.51.100.0/24\n2001:db8::/32\n",
}

func (f *fixture) mustReconcile() {
	f.t.Helper()
	if err := f.agent.Reconcile(context.Background()); err != nil {
		f.t.Fatalf("reconcile: %v", err)
	}
}

func setElems(rs *ir.Ruleset, name string) int {
	for _, s := range rs.Sets {
		if s.Name == name {
			return len(s.Elements)
		}
	}
	return -1
}

func TestReconcileAppliesAndPersists(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	s := f.rep.Snapshot()
	if !s.Configured || s.ConfigVersion != 1 || s.Enforcement != report.EnforcementClosed {
		t.Fatalf("status %+v", s)
	}
	if s.SectionHashes["filter"] == "" {
		t.Error("no filter section hash")
	}
	if got := setElems(f.app.kernel, "list_block_v4"); got != 1 {
		t.Fatalf("list_block_v4 elements = %d", got)
	}
	if v, ok, _ := f.store.LastVersion(); !ok || v != 1 {
		t.Fatalf("persisted version %d %v", v, ok)
	}
	// Unchanged source: no new apply.
	n := f.app.applies
	f.mustReconcile()
	if f.app.applies != n {
		t.Fatalf("unchanged source re-applied (%d -> %d)", n, f.app.applies)
	}
}

// Each rejected manifest must leave enforcement untouched (spec 16, Security).
func TestRejectedManifestsKeepEnforcement(t *testing.T) {
	cases := []struct {
		name    string
		publish func(f *fixture)
		wantErr string
	}{
		{"bad signature", func(f *fixture) {
			f.publish(defaultLists, nil)
			f.writeFile("config.json", append(mustRead(f, "config.json"), ' '))
		}, "signature"},
		{"tampered list", func(f *fixture) {
			f.publish(map[string]string{"block": "203.0.113.0/24\n", "office": defaultLists["office"]}, nil)
			ref := mustRef(f, "block")
			f.writeFile(ref, []byte("0.0.0.0/0\n"))
		}, "sha256"},
		{"wrong environment", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) { m["environment"] = "dev" })
		}, "environment"},
		{"expired", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) { m["expires"] = f.now.Add(-time.Hour).Format(time.RFC3339) })
		}, "expire"},
		{"lower version", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) { m["version"] = 0 })
		}, "version"},
		{"fail-open without local permission", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) {
				pol := m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)
				pol["on_failure"] = "open"
			})
		}, "open"},
		{"safe list override", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) { m["safe_list"] = []any{} })
		}, "safe_list"},
		{"unknown field", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) {
				pol := m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)
				pol["modee"] = "x"
			})
		}, "modee"},
		{"newer schema", func(f *fixture) {
			f.publish(defaultLists, func(m map[string]any) { m["schema_version"] = 99 })
		}, "schema_version"},
		{"empty allowlist", func(f *fixture) {
			f.publish(map[string]string{"block": defaultLists["block"], "office": "# nothing\n"}, nil)
		}, "empty allow lists"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.publish(defaultLists, nil)
			f.mustReconcile()
			before, applies := f.app.kernel, f.app.applies
			c.publish(f)
			err := f.agent.Reconcile(context.Background())
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.wantErr)) {
				t.Fatalf("err = %v, want mention of %q", err, c.wantErr)
			}
			if f.app.kernel != before || f.app.applies != applies {
				t.Fatal("enforcement changed after a rejected manifest")
			}
			s := f.rep.Snapshot()
			if !s.Configured || s.ConfigVersion != 1 || s.LastError == "" {
				t.Fatalf("status after rejection: %+v", s)
			}
		})
	}
}

func TestRestartLoadsLastKnownGood(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.app.kernel = nil // reboot: kernel state gone
	os.RemoveAll(f.srcDir)
	f.newAgent()
	if err := f.agent.ApplyBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := setElems(f.app.kernel, "list_office_v6"); got != 1 {
		t.Fatalf("LKG not applied: list_office_v6 = %d", got)
	}
	if s := f.rep.Snapshot(); !s.Configured {
		t.Fatal("LKG should report configured")
	}
	// Source still down: keeps enforcing, reports the error, stays healthy.
	if err := f.agent.Reconcile(context.Background()); err == nil {
		t.Fatal("expected source error")
	}
	if s := f.rep.Snapshot(); !s.Configured || s.LastError == "" {
		t.Fatalf("status %+v", s)
	}
}

func TestLastKnownGoodTamperRejected(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	rec, err := f.store.Record()
	if err != nil {
		t.Fatal(err)
	}
	// Replace the stored signature with one from another key.
	_, other, _ := sign.GenerateKey()
	b, _ := f.store.Load()
	bad, _ := sign.Sign(b.Manifest, "k1", other)
	b.Signature = bad
	b.Generation = rec.Generation + 1
	if err := f.store.Save(*b); err != nil {
		t.Fatal(err)
	}
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err == nil {
		t.Fatal("tampered LKG accepted")
	}
}

func TestNoLastKnownGood(t *testing.T) {
	f := newFixture(t)
	if err := f.agent.LoadLastKnownGood(context.Background()); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestMaxStalenessFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	os.Remove(filepath.Join(f.srcDir, "config.json"))
	f.now = f.now.Add(2 * time.Hour)
	_ = f.agent.Reconcile(context.Background())
	s := f.rep.Snapshot()
	if s.Policies[0].Name != "web" || s.Policies[0].State != "failed_closed" {
		t.Fatalf("policies %+v", s.Policies)
	}
	if s.Policies[1].State != "enforcing" {
		t.Fatalf("admin has no max_staleness, got %+v", s.Policies[1])
	}
	if s.StaleSeconds < 7200 || !s.Configured {
		t.Fatalf("status %+v", s)
	}
}

func TestDriftReapplies(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if drift, err := f.agent.CheckDrift(context.Background()); err != nil || drift {
		t.Fatalf("no drift expected: %v %v", drift, err)
	}
	f.app.kernel = nil // someone ran `nft flush ruleset`
	drift, err := f.agent.CheckDrift(context.Background())
	if err != nil || !drift || f.app.kernel == nil {
		t.Fatalf("drift not repaired: %v %v", drift, err)
	}
	if f.rep.Snapshot().DriftEvents != 1 {
		t.Fatal("drift not reported")
	}
}

func mustRead(f *fixture, rel string) []byte {
	b, err := os.ReadFile(filepath.Join(f.srcDir, rel))
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func mustRef(f *fixture, list string) string {
	var m config.Manifest
	if err := json.Unmarshal(mustRead(f, "config.json"), &m); err != nil {
		f.t.Fatal(err)
	}
	return m.Filter.Lists[list].Ref
}

func TestAntiRollback(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil) // v1
	f.mustReconcile()
	f.publish(defaultLists, func(m map[string]any) { m["version"] = 3 })
	f.mustReconcile()
	f.publish(defaultLists, func(m map[string]any) { m["version"] = 2 })
	err := f.agent.Reconcile(context.Background())
	if !errors.Is(err, state.ErrRollback) {
		t.Fatalf("err = %v, want ErrRollback", err)
	}
	if v := f.rep.Snapshot().ConfigVersion; v != 3 {
		t.Fatalf("version = %d, want 3", v)
	}
	f.cfg.ForceVersion = true
	f.mustReconcile()
	if v := f.rep.Snapshot().ConfigVersion; v != 2 {
		t.Fatalf("forced rollback: version = %d, want 2", v)
	}
}

func TestSafeListOverlapWarned(t *testing.T) {
	f := newFixture(t)
	// 10.1.0.0/16 is inside the safe-list source 10.0.0.0/8.
	f.publish(map[string]string{"block": "10.1.0.0/16\n192.0.2.0/24\n", "office": defaultLists["office"]}, nil)
	f.mustReconcile()
	var found bool
	for _, w := range f.rep.Snapshot().Warnings {
		if strings.Contains(w, "10.1.0.0/16") && strings.Contains(w, `"ssh"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no safe-list overlap warning: %q", f.rep.Snapshot().Warnings)
	}
}

func TestListStats(t *testing.T) {
	f := newFixture(t)
	f.publish(defaultLists, nil)
	f.mustReconcile()
	byName := func() map[string]report.ListStatus {
		m := map[string]report.ListStatus{}
		for _, l := range f.rep.Snapshot().Lists {
			m[l.Name] = l
		}
		return m
	}
	s := byName()
	if s["office"].V4 != 1 || s["office"].V6 != 1 || s["office"].Added != 2 {
		t.Fatalf("initial office stats %+v", s["office"])
	}
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.0/24\n", "office": defaultLists["office"]}, nil)
	f.mustReconcile()
	s = byName()
	if b := s["block"]; b.Added != 1 || b.Removed != 0 || b.V4 != 2 {
		t.Fatalf("block stats after change %+v", b)
	}
	if o := s["office"]; o.Added != 2 {
		t.Fatalf("unchanged office stats should be kept, got %+v", o)
	}
}

func TestListSourceOverride(t *testing.T) {
	f := newFixture(t)
	other := t.TempDir()
	body := "192.0.2.0/24\n"
	sha := lists.SHA256Hex([]byte(body))
	ref := "lists/block." + sha + ".txt"
	os.MkdirAll(filepath.Join(other, "lists"), 0o755)
	os.WriteFile(filepath.Join(other, ref), []byte(body), 0o644)
	var asked []string
	f.agent.d.ListSource = func(_ context.Context, o string) (source.Source, error) {
		asked = append(asked, o)
		return file.New(o), nil
	}
	f.publish(map[string]string{"office": defaultLists["office"]}, func(m map[string]any) {
		m["filter"].(map[string]any)["lists"].(map[string]any)["block"] =
			map[string]any{"ref": ref, "sha256": sha, "source": other}
	})
	f.mustReconcile()
	if len(asked) != 1 || asked[0] != other {
		t.Fatalf("override source not used: %v", asked)
	}
	if got := setElems(f.app.kernel, "list_block_v4"); got != 1 {
		t.Fatalf("list_block_v4 = %d", got)
	}

	// The same manifest against an http main source: local override refused.
	f2 := newFixture(t)
	f2.cfg.Source.Type = config.SourceHTTP
	f2.agent.d.ListSource = f.agent.d.ListSource
	f2.publish(map[string]string{"office": defaultLists["office"]}, func(m map[string]any) {
		m["filter"].(map[string]any)["lists"].(map[string]any)["block"] =
			map[string]any{"ref": ref, "sha256": sha, "source": other}
	})
	if err := f2.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "local paths") {
		t.Fatalf("err = %v, want local-path refusal", err)
	}
}
