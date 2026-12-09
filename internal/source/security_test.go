package source_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/source/httpsrc"
)

// A FIFO, device or other non-regular file in a file source must be
// refused without blocking (a FIFO without a writer would block a plain
// open forever).
func TestFileSourceRefusesNonRegular(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "config.json"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(dir, "zero")); err != nil {
		t.Fatal(err)
	}
	s := file.New(dir)
	for _, name := range []string{"config.json", "zero"} {
		done := make(chan error, 1)
		go func() { _, _, _, err := s.Fetch(context.Background(), name, ""); done <- err }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s: err = %v, want not a regular file", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: Fetch blocked", name)
		}
	}
}

func TestFileSourceSizeLimit(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "big"), make([]byte, 2000), 0o644)
	s := &file.Source{Base: dir, MaxBytes: 1000}
	if _, _, _, err := s.Fetch(context.Background(), "big", ""); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversize: %v", err)
	}
}

// An https source must not follow a redirect to plain http: the request
// (and basic-auth credentials for the same host) would go out in clear.
func TestHTTPRedirectPolicy(t *testing.T) {
	req := func(raw string) *http.Request {
		u, _ := url.Parse(raw)
		return &http.Request{URL: u}
	}
	if err := httpsrc.CheckRedirect(req("http://h/x"), []*http.Request{req("https://h/x")}); err == nil {
		t.Error("https -> http redirect allowed")
	}
	if err := httpsrc.CheckRedirect(req("http://h/x"), []*http.Request{req("http://h/a"), req("https://h/x")}); err == nil {
		t.Error("http -> https -> http redirect allowed")
	}
	if err := httpsrc.CheckRedirect(req("https://cdn/x"), []*http.Request{req("https://h/x")}); err != nil {
		t.Errorf("https -> https on another host refused: %v", err)
	}
	if err := httpsrc.CheckRedirect(req("http://h2/x"), []*http.Request{req("http://h/x")}); err != nil {
		t.Errorf("http -> http refused: %v", err)
	}
	via := make([]*http.Request, httpsrc.MaxRedirects)
	for i := range via {
		via[i] = req("https://h/x")
	}
	if err := httpsrc.CheckRedirect(req("https://h/y"), via); err == nil {
		t.Error("redirect loop not stopped")
	}

	// End to end: the default client applies the policy. The TLS server
	// redirects to a plain-http server that must never be reached.
	var hit bool
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer tlsSrv.Close()
	// Trust the test certificate through the default transport, which
	// httpsrc.New's client uses.
	dt := http.DefaultTransport.(*http.Transport)
	old := dt.TLSClientConfig
	dt.TLSClientConfig = tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig
	defer func() { dt.TLSClientConfig = old }()
	s, err := httpsrc.New(strings.Replace(tlsSrv.URL, "https://", "https://u:secret@", 1)+"/base", httpsrc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = s.Fetch(context.Background(), "config.json", "")
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("err = %v, want refused redirect", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks the password: %v", err)
	}
	if hit {
		t.Error("plain-http target was contacted")
	}
}

// FetchMax caps one fetch below the source's own limit: in every source
// (while reading) and, for other implementations, after the fact.
func TestFetchMax(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "obj"), []byte(strings.Repeat("x", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	defer srv.Close()
	hs, err := httpsrc.New(srv.URL+"/", httpsrc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]source.Source{
		"file":  file.New(dir),
		"http":  hs,
		"plain": plainSource{file.New(dir)},
	} {
		if _, ok := s.(source.LimitedFetcher); !ok && name != "plain" {
			t.Errorf("%s: not a LimitedFetcher", name)
		}
		if _, _, _, err := source.FetchMax(context.Background(), s, "obj", "", 99); err == nil || !strings.Contains(err.Error(), "99") {
			t.Errorf("%s: limit 99: err = %v", name, err)
		}
		for _, limit := range []int64{100, 0} {
			data, _, _, err := source.FetchMax(context.Background(), s, "obj", "", limit)
			if err != nil || len(data) != 100 {
				t.Errorf("%s: limit %d: %d bytes, err %v", name, limit, len(data), err)
			}
		}
	}
	// A caller's limit never raises the source's own.
	if _, _, _, err := source.FetchMax(context.Background(), &file.Source{Base: dir, MaxBytes: 50}, "obj", "", 1000); err == nil {
		t.Error("source limit 50 exceeded with a caller limit of 1000")
	}
}

// plainSource hides FetchLimit, exercising FetchMax's fallback.
type plainSource struct{ s source.Source }

func (p plainSource) Fetch(ctx context.Context, path, etag string) ([]byte, string, bool, error) {
	return p.s.Fetch(ctx, path, etag)
}
