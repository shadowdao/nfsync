package haproxy

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

// fakeEnv is an Applier wired to a fake haproxy binary and reload command
// (shell scripts) and a fake dialer.
type fakeEnv struct {
	t      *testing.T
	dir    string // config dir
	log    string // reload log: one line per reload, the current target
	failRe string // reload fails while this file exists
	dialOK atomic.Bool
	dials  atomic.Int32
	a      *Applier
}

func newFakeEnv(t *testing.T) *fakeEnv {
	t.Helper()
	tmp := t.TempDir()
	e := &fakeEnv{t: t, dir: filepath.Join(tmp, "etc", "nfsync"), log: filepath.Join(tmp, "reloads.log"), failRe: filepath.Join(tmp, "fail-reload")}
	e.dialOK.Store(true)
	// haproxy -c -f <cfg>: fails when the config contains "bad-server".
	bin := filepath.Join(tmp, "fake-haproxy")
	script := "#!/bin/sh\n[ \"$1\" = -c ] && [ \"$2\" = -f ] || { echo usage >&2; exit 64; }\n" +
		"if grep -q bad-server \"$3\"; then echo \"[ALERT] parsing [$3:20] : 'server bad-server': could not resolve address\" >&2; exit 1; fi\n" +
		"for f in $(sed -n 's/.*-f \\(lists\\/[^ ]*\\).*/\\1/p' \"$3\"); do [ -f \"$(dirname \"$3\")/$f\" ] || { echo \"missing $f\" >&2; exit 1; }; done\n" +
		"echo \"Configuration file is valid\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	reload := `readlink "$(dirname "$NFSYNC_PROXY_CONFIG")" >>"$1"; if [ -e "$2" ]; then echo "reload failed" >&2; exit 1; fi`
	a, err := New(Options{
		Bin: bin, Dir: e.dir, ReloadCommand: []string{"sh", "-c", reload, "reload", e.log, e.failRe},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			e.dials.Add(1)
			if !e.dialOK.Load() {
				return nil, errors.New("connection refused")
			}
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	a.o.CheckTimeout = 300e6 // 300ms keeps the failing listener check short
	e.a = a
	return e
}

func (e *fakeEnv) reloads() []string {
	b, err := os.ReadFile(e.log)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Fields(string(b))
}

func (e *fakeEnv) gens() []string {
	ents, err := os.ReadDir(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, x := range ents {
		out = append(out, x.Name())
	}
	return out
}

func testConfig(t *testing.T, server string, deny ...string) *Config {
	t.Helper()
	ls := map[string]lists.List{}
	for _, d := range deny {
		ls[d] = lists.List{V4: pfx("192.0.2.0/24")}
	}
	c, err := Render(Input{
		Proxy: &config.Proxy{
			Listeners: []config.Listener{{Name: "web", Port: 8443, Backend: "app", Deny: deny}},
			Backends:  []config.Backend{{Name: "app", Servers: []config.Server{{Name: server, Address: "127.0.0.1:9000"}}}},
		},
		Lists: ls,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestApplyNewThenNoop(t *testing.T) {
	e := newFakeEnv(t)
	ctx := context.Background()
	c := testConfig(t, "s1", "block")
	if err := e.a.Validate(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(e.dir, CurrentLink)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Validate changed the config dir: %v", e.gens())
	}
	res, err := e.a.Apply(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Reloads != 1 || res.ReloadErrors != 0 || res.Restored {
		t.Fatalf("result: %+v", res)
	}
	if got := e.a.CurrentHash(); got != c.Hash {
		t.Fatalf("current = %q, want %q", got, c.Hash)
	}
	for p, want := range c.Files {
		got, err := os.ReadFile(filepath.Join(e.dir, CurrentLink, p))
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: %v %q", p, err, got)
		}
	}
	if r := e.reloads(); !slices.Equal(r, []string{"cfg-" + c.Hash}) {
		t.Fatalf("reloads: %v", r)
	}
	if e.dials.Load() == 0 {
		t.Fatal("listeners not checked")
	}

	// Byte-identical: no-op, no reload, no validation.
	res, err = e.a.Apply(ctx, testConfig(t, "s1", "block"))
	if err != nil || res.Changed || res.Reloads != 0 {
		t.Fatalf("no-op apply: %+v %v", res, err)
	}
	if len(e.reloads()) != 1 {
		t.Fatalf("no-op reloaded: %v", e.reloads())
	}
}

func TestApplyValidateFailureChangesNothing(t *testing.T) {
	e := newFakeEnv(t)
	ctx := context.Background()
	good := testConfig(t, "s1")
	if _, err := e.a.Apply(ctx, good); err != nil {
		t.Fatal(err)
	}
	before := e.gens()
	bad := testConfig(t, "bad-server")
	err := e.a.Validate(ctx, bad)
	if err == nil || !strings.Contains(err.Error(), "could not resolve address") {
		t.Fatalf("Validate: %v", err)
	}
	if strings.Contains(err.Error(), e.dir) {
		t.Errorf("error leaks the staging path: %v", err)
	}
	res, err := e.a.Apply(ctx, bad)
	if err == nil || !strings.Contains(err.Error(), "haproxy -c") {
		t.Fatalf("Apply: %v", err)
	}
	if res.Reloads != 0 || res.Changed || res.Restored {
		t.Fatalf("result: %+v", res)
	}
	if e.a.CurrentHash() != good.Hash || len(e.reloads()) != 1 {
		t.Fatalf("config changed: current %s, reloads %v", e.a.CurrentHash(), e.reloads())
	}
	if after := e.gens(); !slices.Equal(before, after) {
		t.Fatalf("config dir changed: %v -> %v", before, after)
	}
}

func TestApplyReloadFailureRestores(t *testing.T) {
	e := newFakeEnv(t)
	ctx := context.Background()
	old := testConfig(t, "s1")
	if _, err := e.a.Apply(ctx, old); err != nil {
		t.Fatal(err)
	}
	// The reload of the new config fails; the restore's reload succeeds.
	if err := os.WriteFile(e.failRe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	newCfg := testConfig(t, "s2", "block")
	res, err := applyThenClear(e, ctx, newCfg)
	if err == nil || !strings.Contains(err.Error(), "reload failed") || !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Restored || res.Changed || res.Reloads != 2 || res.ReloadErrors != 1 {
		t.Fatalf("result: %+v", res)
	}
	if e.a.CurrentHash() != old.Hash {
		t.Fatal("previous config not restored")
	}
	want := []string{"cfg-" + old.Hash, "cfg-" + newCfg.Hash, "cfg-" + old.Hash}
	if r := e.reloads(); !slices.Equal(r, want) {
		t.Fatalf("reloads: %v, want %v", r, want)
	}
}

// applyThenClear applies c while the reload-failure marker exists, removing
// the marker after the first reload so that the restore's reload succeeds.
func applyThenClear(e *fakeEnv, ctx context.Context, c *Config) (Result, error) {
	orig := e.a.o.ReloadCommand
	defer func() { e.a.o.ReloadCommand = orig }()
	script := strings.Replace(orig[2], `exit 1; fi`, `rm -f "$2"; exit 1; fi`, 1)
	e.a.o.ReloadCommand = []string{"sh", "-c", script, "reload", e.log, e.failRe}
	return e.a.Apply(ctx, c)
}

func TestApplyListenerCheckFailureRestores(t *testing.T) {
	e := newFakeEnv(t)
	ctx := context.Background()
	old := testConfig(t, "s1")
	if _, err := e.a.Apply(ctx, old); err != nil {
		t.Fatal(err)
	}
	e.dialOK.Store(false)
	res, err := e.a.Apply(ctx, testConfig(t, "s2"))
	if err == nil || !strings.Contains(err.Error(), `listener "web" (127.0.0.1:8443) does not accept connections`) {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Restored || res.Reloads != 2 || res.ReloadErrors != 0 {
		t.Fatalf("result: %+v", res)
	}
	if e.a.CurrentHash() != old.Hash {
		t.Fatal("previous config not restored")
	}
}

func TestApplyFirstFailureRemovesConfig(t *testing.T) {
	e := newFakeEnv(t)
	if err := os.WriteFile(e.failRe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := e.a.Apply(context.Background(), testConfig(t, "s1"))
	if err == nil || !strings.Contains(err.Error(), "no previous config") {
		t.Fatalf("Apply: %v", err)
	}
	if res.Reloads != 1 || !res.Restored {
		t.Fatalf("result: %+v", res)
	}
	if e.a.CurrentHash() != "" {
		t.Fatal("failed config left in place")
	}
}

func TestApplyKeepsCurrentAndPrevious(t *testing.T) {
	e := newFakeEnv(t)
	ctx := context.Background()
	var hashes []string
	for _, s := range []string{"s1", "s2", "s3"} {
		c := testConfig(t, s)
		if _, err := e.a.Apply(ctx, c); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, c.Hash)
	}
	want := []string{"cfg-" + hashes[1], "cfg-" + hashes[2], CurrentLink}
	slices.Sort(want)
	if got := e.gens(); !slices.Equal(got, want) {
		t.Fatalf("config dir: %v, want %v", got, want)
	}
	// Going back to a kept config works like any other apply.
	c := testConfig(t, "s2")
	if res, err := e.a.Apply(ctx, c); err != nil || !res.Changed {
		t.Fatalf("%+v %v", res, err)
	}
	if e.a.CurrentHash() != hashes[1] {
		t.Fatal("not switched back")
	}
}

func TestApplyCancelledContextStillRestores(t *testing.T) {
	e := newFakeEnv(t)
	old := testConfig(t, "s1")
	if _, err := e.a.Apply(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	e.dialOK.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	e.a.o.Dial = func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return nil, errors.New("refused")
	}
	_, err := e.a.Apply(ctx, testConfig(t, "s2"))
	if err == nil {
		t.Fatal("want error")
	}
	if e.a.CurrentHash() != old.Hash {
		t.Fatal("cancelled apply left the new config in place")
	}
}

func TestNewValidatesOptions(t *testing.T) {
	if _, err := New(Options{Dir: "rel", ReloadCommand: []string{"x"}}); err == nil {
		t.Error("relative dir accepted")
	}
	if _, err := New(Options{Dir: "/x"}); err == nil {
		t.Error("empty reload command accepted")
	}
	a, err := New(Options{Dir: "/etc/haproxy/nfsync", ReloadCommand: []string{"true"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ConfigPath() != "/etc/haproxy/nfsync/current/haproxy.cfg" {
		t.Error(a.ConfigPath())
	}
}

// TestApplyRefusesInsecureConfigDir: a config dir (or parent) that others
// can write would let them make root load a config of their choosing.
func TestApplyRefusesInsecureConfigDir(t *testing.T) {
	for _, tc := range []struct {
		name  string
		chmod func(e *fakeEnv) string // returns the path made insecure
	}{
		{"dir world-writable", func(e *fakeEnv) string { return e.dir }},
		{"dir group-writable", func(e *fakeEnv) string { return e.dir }},
		{"parent world-writable", func(e *fakeEnv) string { return filepath.Dir(e.dir) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFakeEnv(t)
			if err := os.MkdirAll(e.dir, 0o755); err != nil {
				t.Fatal(err)
			}
			p := tc.chmod(e)
			mode := os.FileMode(0o777)
			if strings.Contains(tc.name, "group") {
				mode = 0o775
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			c := testConfig(t, "s1")
			if err := e.a.Validate(context.Background(), c); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
				t.Fatalf("Validate: got %v, want insecure dir error", err)
			}
			if _, err := e.a.Apply(context.Background(), c); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
				t.Fatalf("Apply: got %v, want insecure dir error", err)
			}
			if got := e.reloads(); len(got) != 0 {
				t.Fatalf("reloaded: %v", got)
			}
		})
	}
}

func TestApplyAllowsStickyParent(t *testing.T) {
	e := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(e.dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(e.dir), 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.Apply(context.Background(), testConfig(t, "s1")); err != nil {
		t.Fatal(err)
	}
}

func TestApplyRefusesSymlinkedDirToInsecureTarget(t *testing.T) {
	e := newFakeEnv(t)
	target := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(target, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(e.dir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, e.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := e.a.Apply(context.Background(), testConfig(t, "s1")); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("got %v, want insecure dir error", err)
	}
}
