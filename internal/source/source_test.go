package source_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/source/httpsrc"
)

func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"a":1}`), 0o644)
	s := file.New(dir)
	ctx := context.Background()
	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"a":1}` || etag == "" {
		t.Fatalf("first fetch: %q %q %v %v", data, etag, changed, err)
	}
	if _, _, changed, err := s.Fetch(ctx, "config.json", etag); err != nil || changed {
		t.Fatalf("conditional fetch: changed=%v err=%v", changed, err)
	}
	if _, _, _, err := s.Fetch(ctx, "lists/missing.txt", ""); !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../../b", "", "a//b"} {
		if _, _, _, err := s.Fetch(ctx, bad, ""); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
}

func TestHTTPSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/base/config.json":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			w.Write([]byte("hello"))
		case "/base/lists/x.txt":
			w.Write([]byte("10.0.0.0/8\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s, err := httpsrc.New(srv.URL+"/base", httpsrc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != "hello" || etag != `"v1"` {
		t.Fatalf("fetch: %q %q %v %v", data, etag, changed, err)
	}
	if _, _, changed, err := s.Fetch(ctx, "config.json", etag); err != nil || changed {
		t.Fatalf("conditional: %v %v", changed, err)
	}
	if data, _, _, err := s.Fetch(ctx, "lists/x.txt", ""); err != nil || string(data) != "10.0.0.0/8\n" {
		t.Fatalf("list: %q %v", data, err)
	}
	if _, _, _, err := s.Fetch(ctx, "nope", ""); !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("404: %v", err)
	}
	if _, _, _, err := s.Fetch(ctx, "../x", ""); err == nil {
		t.Fatal("traversal accepted")
	}
	if _, err := httpsrc.New("ftp://x", httpsrc.Options{}); err == nil {
		t.Fatal("ftp accepted")
	}
}

// Credentials in the base URL are sent as HTTP basic auth and never appear
// in error messages.
func TestHTTPSourceBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "agent" || p != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	authed := strings.Replace(srv.URL, "http://", "http://agent:s3cret@", 1)
	s, err := httpsrc.New(authed+"/base", httpsrc.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := s.Fetch(context.Background(), "config.json", ""); err != nil || string(data) != "ok" {
		t.Fatalf("authed fetch: %q %v", data, err)
	}
	bad, _ := httpsrc.New(strings.Replace(srv.URL, "http://", "http://agent:wrong@", 1)+"/base", httpsrc.Options{})
	_, _, _, err = bad.Fetch(context.Background(), "config.json", "")
	if err == nil || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("want 401 error without the password, got %v", err)
	}
}
