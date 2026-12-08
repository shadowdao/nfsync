package s3src_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/s3src"
)

// isolateAWS makes the SDK default chain resolve static test credentials
// only: no shared files, no instance metadata.
func isolateAWS(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

// fakeS3 emulates path-style GetObject for one bucket.
type fakeS3 struct {
	t       *testing.T
	bucket  string
	objects map[string]string // key -> body
	etags   map[string]string // key -> quoted ETag
	mu      sync.Mutex
	reqs    []*http.Request
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		f.t.Errorf("unsigned request: %v", r.Header)
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	w.Header().Set("Content-Type", "application/xml")
	if bucket != f.bucket {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>` + bucket + `</BucketName></Error>`))
		return
	}
	switch key {
	case "prefix/chunked-big":
		// No Content-Length: the size cap must come from the LimitReader.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		for range 10 {
			w.Write([]byte(strings.Repeat("x", 50)))
			w.(http.Flusher).Flush()
		}
		return
	}
	body, ok := f.objects[key]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message><Key>` + key + `</Key></Error>`))
		return
	}
	etag := f.etags[key]
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == etag {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Write([]byte(body))
}

func newFake(t *testing.T) (*fakeS3, *httptest.Server) {
	f := &fakeS3{
		t:      t,
		bucket: "nfsync-test",
		objects: map[string]string{
			"prefix/config.json":     `{"a":1}`,
			"prefix/lists/x.abc.txt": "10.0.0.0/8\n",
			"prefix/big":             strings.Repeat("y", 300),
		},
		etags: map[string]string{
			"prefix/config.json":     `"etag-v1"`,
			"prefix/lists/x.abc.txt": `"etag-list"`,
			"prefix/big":             `"etag-big"`,
		},
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func TestFetch(t *testing.T) {
	isolateAWS(t)
	f, srv := newFake(t)
	ctx := context.Background()
	s, err := s3src.New(ctx, "s3://nfsync-test/prefix", s3src.Options{Endpoint: srv.URL, PathStyle: true, MaxBytes: 200})
	if err != nil {
		t.Fatal(err)
	}
	if s.Bucket() != "nfsync-test" || s.Prefix() != "prefix/" {
		t.Fatalf("bucket/prefix = %q %q", s.Bucket(), s.Prefix())
	}

	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"a":1}` || etag != `"etag-v1"` {
		t.Fatalf("first fetch: %q %q %v %v", data, etag, changed, err)
	}
	data, etag2, changed, err := s.Fetch(ctx, "config.json", etag)
	if err != nil || changed || data != nil || etag2 != etag {
		t.Fatalf("conditional fetch: %q %q %v %v", data, etag2, changed, err)
	}
	if got := f.reqs[len(f.reqs)-1].Header.Get("If-None-Match"); got != `"etag-v1"` {
		t.Errorf("If-None-Match = %q", got)
	}
	// A stale ETag fetches the object again.
	if data, _, changed, err := s.Fetch(ctx, "config.json", `"old"`); err != nil || !changed || string(data) != `{"a":1}` {
		t.Fatalf("stale etag: %q %v %v", data, changed, err)
	}
	if data, _, _, err := s.Fetch(ctx, "lists/x.abc.txt", ""); err != nil || string(data) != "10.0.0.0/8\n" {
		t.Fatalf("list: %q %v", data, err)
	}
	if got := f.reqs[len(f.reqs)-1].URL.Path; got != "/nfsync-test/prefix/lists/x.abc.txt" {
		t.Errorf("request path = %q", got)
	}

	_, _, _, err = s.Fetch(ctx, "missing.txt", "")
	if !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("NoSuchKey: %v", err)
	}
	if !strings.Contains(err.Error(), "missing.txt") {
		t.Errorf("NoSuchKey error does not name the object: %v", err)
	}

	if _, _, _, err := s.Fetch(ctx, "big", ""); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversize (Content-Length): %v", err)
	}
	if _, _, _, err := s.Fetch(ctx, "chunked-big", ""); err == nil || !strings.Contains(err.Error(), "exceeds 200 bytes") {
		t.Fatalf("oversize (streamed): %v", err)
	}

	n := len(f.reqs)
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../../b", "", "a//b"} {
		if _, _, _, err := s.Fetch(ctx, bad, ""); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
	if len(f.reqs) != n {
		t.Error("invalid paths reached the server")
	}
}

func TestNoSuchBucket(t *testing.T) {
	isolateAWS(t)
	_, srv := newFake(t)
	ctx := context.Background()
	s, err := s3src.New(ctx, "s3://other-bucket/", s3src.Options{Endpoint: srv.URL, PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = s.Fetch(ctx, "config.json", "")
	if err == nil || errors.Is(err, source.ErrNotFound) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("NoSuchBucket: %v", err)
	}
}

func TestNewErrors(t *testing.T) {
	isolateAWS(t)
	ctx := context.Background()
	for _, u := range []string{"http://bucket/x", "s3://", "s3://Bad_Bucket/", "s3://bucket/../x"} {
		if _, err := s3src.New(ctx, u, s3src.Options{Endpoint: "http://127.0.0.1:1"}); err == nil {
			t.Errorf("New(%q) accepted", u)
		}
	}
	if _, err := s3src.New(ctx, "s3://bucket/", s3src.Options{Endpoint: "minio:9000"}); err == nil {
		t.Error("endpoint without scheme accepted")
	}
	// No region anywhere and no endpoint (IMDS disabled): a clear error.
	if _, err := s3src.New(ctx, "s3://bucket/", s3src.Options{}); err == nil || !strings.Contains(err.Error(), "region") {
		t.Errorf("missing region: %v", err)
	}
	if _, err := s3src.New(ctx, "s3://bucket/", s3src.Options{Region: "eu-west-1"}); err != nil {
		t.Errorf("explicit region: %v", err)
	}
	t.Setenv("AWS_REGION", "eu-central-1")
	if _, err := s3src.New(ctx, "s3://bucket/", s3src.Options{}); err != nil {
		t.Errorf("AWS_REGION: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	isolateAWS(t)
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	s, err := s3src.New(context.Background(), "s3://bucket/", s3src.Options{Endpoint: srv.URL, PathStyle: true, Timeout: 200e6})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err == nil {
		t.Fatal("expected timeout")
	}
}
