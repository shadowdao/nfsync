package build

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/sign"
)

// signedRelease builds the test project into a new directory, signed with a
// fresh key, and returns the directory and the trusted key.
func signedRelease(t *testing.T) (string, sign.Key) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	res := mustBuild(t, writeProject(t, testProject, defaultFiles()), Options{Version: 5, Now: time.Now()})
	if err := res.Sign(priv, "k1"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := res.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir, sign.Key{KeyID: "k1", Public: pub}
}

// recorder is a fake Uploader that records calls in order.
type recorder struct {
	name    string
	mu      *sync.Mutex
	calls   *[]string
	objects map[string][]byte
	failOn  string
}

func newRecorder(name string, calls *[]string, mu *sync.Mutex) *recorder {
	return &recorder{name: name, mu: mu, calls: calls, objects: map[string][]byte{}}
}

func (r *recorder) Location() string { return r.name + ":" }
func (r *recorder) Same(_ context.Context, p string, data []byte) (bool, error) {
	old, ok := r.objects[p]
	return ok && bytes.Equal(old, data), nil
}
func (r *recorder) Put(_ context.Context, p string, data []byte, kind ObjectKind) error {
	if p == r.failOn {
		return errors.New("injected failure")
	}
	r.mu.Lock()
	*r.calls = append(*r.calls, fmt.Sprintf("%s %s %s", r.name, kind, p))
	r.mu.Unlock()
	r.objects[p] = bytes.Clone(data)
	return nil
}

func TestPublishOrder(t *testing.T) {
	dir, key := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{Keys: []sign.Key{key}, Environment: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if !rel.Verified || rel.KeyID != "k1" || len(rel.Lists) != 2 {
		t.Fatalf("%+v", rel)
	}
	var calls []string
	var mu sync.Mutex
	dest := newRecorder("dest", &calls, &mu)
	shared := newRecorder("shared", &calls, &mu)
	opts := PublishOptions{ListUploader: func(_ context.Context, src string) (Uploader, error) {
		if src != "s3://shared-feeds/nfsync/" {
			t.Errorf("override %q", src)
		}
		return shared, nil
	}}
	if _, err := Publish(context.Background(), rel, dest, opts); err != nil {
		t.Fatal(err)
	}
	abuse, vpn := rel.Manifest.Filter.Lists["abuse"].Ref, rel.Manifest.Filter.Lists["office-vpn"].Ref
	want := []string{
		"shared list " + abuse,
		"dest list " + vpn,
		"dest signature config.json.sig",
		"dest manifest config.json",
	}
	if fmt.Sprint(calls) != fmt.Sprint(want) {
		t.Fatalf("calls:\n%q\nwant\n%q", calls, want)
	}

	// Republishing the same release uploads nothing.
	calls = nil
	steps, err := Publish(context.Background(), rel, dest, opts)
	if err != nil || len(calls) != 0 || len(steps) != 4 || !steps[3].Skipped {
		t.Fatalf("republish: %v %q %+v", err, calls, steps)
	}

	// Dry run uploads nothing; without a ListUploader the override list is skipped.
	calls = nil
	fresh := newRecorder("fresh", &calls, &mu)
	var log bytes.Buffer
	steps, err = Publish(context.Background(), rel, fresh, PublishOptions{DryRun: true, Log: &log})
	if err != nil || len(calls) != 0 || len(steps) != 3 {
		t.Fatalf("dry run: %v %q %+v", err, calls, steps)
	}
	if !strings.Contains(log.String(), "would upload fresh:config.json") || !strings.Contains(log.String(), "publish it there separately") {
		t.Fatal(log.String())
	}

	// A failing list upload stops before the signature and manifest.
	calls = nil
	failing := newRecorder("f", &calls, &mu)
	failing.failOn = vpn
	if _, err := Publish(context.Background(), rel, failing, PublishOptions{}); err == nil {
		t.Fatal("no error")
	}
	if _, ok := failing.objects["config.json"]; ok || len(failing.objects) != 0 {
		t.Fatalf("manifest published after a failed list: %v", calls)
	}
}

func TestVerifyLocalReleaseFailures(t *testing.T) {
	tests := []struct {
		name   string
		mangle func(t *testing.T, dir string)
		opts   func(key sign.Key) VerifyOptions
		want   string
	}{
		{"missing list", func(t *testing.T, dir string) {
			os.RemoveAll(filepath.Join(dir, "lists"))
		}, nil, `list "abuse"`},
		{"hash mismatch", func(t *testing.T, dir string) {
			ms, _ := filepath.Glob(filepath.Join(dir, "lists", "office-vpn.*.txt"))
			write(t, ms[0], "10.0.0.0/8\n")
		}, nil, "the manifest says"},
		{"missing signature", func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, SignatureName))
		}, nil, "config.json.sig missing"},
		{"malformed signature", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, SignatureName), `{"key_id":"k1"}`)
		}, nil, "malformed signature"},
		{"bad signature", func(t *testing.T, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, ManifestName))
			write(t, filepath.Join(dir, ManifestName), strings.Replace(string(b), `"version": 5`, `"version": 6`, 1))
		}, func(k sign.Key) VerifyOptions { return VerifyOptions{Keys: []sign.Key{k}} }, "signature verification failed"},
		{"untrusted key", func(t *testing.T, dir string) {}, func(k sign.Key) VerifyOptions {
			return VerifyOptions{Keys: []sign.Key{{KeyID: "other", Public: k.Public}}}
		}, "not trusted"},
		{"wrong environment", func(t *testing.T, dir string) {}, func(k sign.Key) VerifyOptions {
			return VerifyOptions{Environment: "staging"}
		}, `manifest is for environment "prod"`},
		{"expired", func(t *testing.T, dir string) {}, func(k sign.Key) VerifyOptions {
			return VerifyOptions{Now: time.Now().Add(30 * 24 * time.Hour)}
		}, "manifest expired"},
		{"not plain JSON", func(t *testing.T, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, ManifestName))
			write(t, filepath.Join(dir, ManifestName), "// c\n"+string(b))
		}, nil, "invalid JSON"},
		{"missing manifest", func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, ManifestName))
		}, nil, "no such file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, key := signedRelease(t)
			tc.mangle(t, dir)
			var o VerifyOptions
			if tc.opts != nil {
				o = tc.opts(key)
			}
			_, err := VerifyLocalRelease(dir, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPublishFile(t *testing.T) {
	dir, key := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{Keys: []sign.Key{key}})
	if err != nil {
		t.Fatal(err)
	}
	destDir := filepath.Join(t.TempDir(), "pub")
	up, err := OpenUploader(context.Background(), "file://"+destDir, SourceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if up.Location() != "file://"+filepath.ToSlash(destDir)+"/" {
		t.Fatal(up.Location())
	}
	if _, err := Publish(context.Background(), rel, up, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	src, dst := readTree(t, dir), readTree(t, destDir)
	// The override list was skipped (no ListUploader); everything else matches.
	if len(dst) != 3 {
		t.Fatalf("published %v", dst)
	}
	for k, v := range dst {
		if src[k] != v {
			t.Errorf("%s differs", k)
		}
	}
	// Published files are readable by the agent and no temp files remain.
	ents, _ := os.ReadDir(destDir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("temp file left: %s", e.Name())
		}
	}
	fi, _ := os.Stat(filepath.Join(destDir, ManifestName))
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}

	for _, bad := range []string{"file://host/x", "ftp://x/", ""} {
		if _, err := OpenUploader(context.Background(), bad, SourceOptions{}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// davServer is a minimal WebDAV-ish server: PUT needs an existing parent
// collection (409 otherwise), MKCOL creates one.
type davServer struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool
	log   []string
}

func (d *davServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if u, p, ok := r.BasicAuth(); !ok || u != "ci" || p != "s3cret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	d.log = append(d.log, r.Method+" "+r.URL.Path)
	switch r.Method {
	case http.MethodGet:
		b, ok := d.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	case http.MethodPut:
		parent := r.URL.Path[:strings.LastIndex(r.URL.Path, "/")+1]
		if !d.dirs[parent] {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if r.Header.Get("Cache-Control") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(r.Body)
		d.files[r.URL.Path] = b
		w.WriteHeader(http.StatusCreated)
	case "MKCOL":
		if d.dirs[r.URL.Path] {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		d.dirs[r.URL.Path] = true
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestPublishHTTP(t *testing.T) {
	dir, _ := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dav := &davServer{files: map[string][]byte{}, dirs: map[string]bool{"/": true, "/nfsync/": true, "/nfsync/prod/": true}}
	srv := httptest.NewServer(dav)
	defer srv.Close()
	dest := strings.Replace(srv.URL, "http://", "http://ci:s3cret@", 1) + "/nfsync/prod"
	up, err := OpenUploader(context.Background(), dest, SourceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(up.Location(), "s3cret") {
		t.Fatalf("password in location %s", up.Location())
	}
	if _, err := Publish(context.Background(), rel, up, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	vpn := rel.Manifest.Filter.Lists["office-vpn"].Ref
	if !bytes.Equal(dav.files["/nfsync/prod/config.json"], rel.Raw) || dav.files["/nfsync/prod/"+vpn] == nil ||
		!dav.dirs["/nfsync/prod/lists/"] {
		t.Fatalf("server state: %v", dav.log)
	}
	// Second publish: GETs only.
	dav.log = nil
	if _, err := Publish(context.Background(), rel, up, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, l := range dav.log {
		if !strings.HasPrefix(l, "GET ") {
			t.Fatalf("unexpected request on republish: %v", dav.log)
		}
	}
}
