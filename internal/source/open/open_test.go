package open_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source/consulsrc"
	"github.com/shadowdao/nfsync/internal/source/file"
	"github.com/shadowdao/nfsync/internal/source/httpsrc"
	"github.com/shadowdao/nfsync/internal/source/open"
	"github.com/shadowdao/nfsync/internal/source/s3src"
)

func isolateAWS(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func TestSource(t *testing.T) {
	isolateAWS(t)
	ctx := context.Background()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o644)

	for _, tc := range []struct {
		cfg  config.SourceConfig
		want string
	}{
		{config.SourceConfig{Type: "file", URL: dir}, "file"},
		{config.SourceConfig{URL: dir}, "file"},
		{config.SourceConfig{URL: "file://" + dir}, "file"},
		{config.SourceConfig{Type: "http", URL: "https://example.com/nfsync"}, "http"},
		{config.SourceConfig{URL: "http://example.com/"}, "http"},
		{config.SourceConfig{URL: "s3://bucket/prod/", Region: "eu-west-1"}, "s3"},
		{config.SourceConfig{Type: "s3", URL: "s3://bucket", Endpoint: "http://minio:9000", PathStyle: true}, "s3"},
		{config.SourceConfig{URL: "consul://127.0.0.1:8500/nfsync/prod/"}, "consul"},
		{config.SourceConfig{Type: "consul", URL: "consul+https://consul:8501/x/", Consul: config.ConsulSourceConfig{Datacenter: "dc1"}}, "consul"},
	} {
		s, err := open.Source(ctx, tc.cfg, open.Options{})
		if err != nil {
			t.Errorf("%+v: %v", tc.cfg, err)
			continue
		}
		var got string
		switch s.(type) {
		case *file.Source:
			got = "file"
		case *httpsrc.Source:
			got = "http"
		case *s3src.Source:
			got = "s3"
		case *consulsrc.Source:
			got = "consul"
		}
		if got != tc.want {
			t.Errorf("%+v: got %T, want %s", tc.cfg, s, tc.want)
		}
		if got == "file" {
			if data, _, _, err := s.Fetch(ctx, "config.json", ""); err != nil || string(data) != "{}" {
				t.Errorf("%+v: fetch %q %v", tc.cfg, data, err)
			}
		}
	}

	for _, bad := range []config.SourceConfig{
		{Type: "ftp", URL: "ftp://x"},
		{Type: "consul", URL: "http://x"},
		{Type: "consul", URL: "consul+https://x/", Consul: config.ConsulSourceConfig{CAFile: "/nonexistent/ca.pem"}},
		{Type: "http", URL: "ftp://x"},
		{Type: "s3", URL: "s3://Bad_Bucket"},
		{Type: "file", URL: ""},
		{Type: "file", URL: "file://host/x"},
	} {
		if _, err := open.Source(ctx, bad, open.Options{}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestOverride(t *testing.T) {
	isolateAWS(t)
	ctx := context.Background()
	main := config.SourceConfig{Type: "s3", URL: "s3://main/prod/", Endpoint: "http://127.0.0.1:1", PathStyle: true,
		Timeout: &config.Duration{Duration: 5 * time.Second}}

	ok := []string{"/srv/lists", "file:///srv/lists", "https://cdn.example.com/lists/", "s3://other-bucket/lists/"}
	for _, u := range ok {
		if _, err := open.Override(ctx, u, main, open.Options{}); err != nil {
			t.Errorf("Override(%q): %v", u, err)
		}
	}
	bad := []string{"relative/dir", "ftp://x/y", "gs://bucket/x", "consul://x", "consul+https://x/y/", "https://", "http://x/?q=1", "s3://B/", "file://remote/x"}
	for _, u := range bad {
		if _, err := open.Override(ctx, u, main, open.Options{}); err == nil {
			t.Errorf("Override(%q) accepted", u)
		}
	}
	// An s3 override from an http main source does not inherit an endpoint,
	// so with no region resolvable it fails clearly.
	httpMain := config.SourceConfig{Type: "http", URL: "https://example.com/"}
	if _, err := open.Override(ctx, "s3://other-bucket/", httpMain, open.Options{}); err == nil || !strings.Contains(err.Error(), "region") {
		t.Errorf("s3 override without region: %v", err)
	}
}

// TestOverrideInheritsS3Settings checks that an s3:// list override reaches
// the main source's endpoint with path-style addressing.
func TestOverrideInheritsS3Settings(t *testing.T) {
	isolateAWS(t)
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("ETag", `"x"`)
		w.Write([]byte("10.0.0.0/8\n"))
	}))
	defer srv.Close()
	main := config.SourceConfig{Type: "s3", URL: "s3://main/prod/", Endpoint: srv.URL, PathStyle: true}
	c, err := open.NewCache(context.Background(), main, open.Options{UserAgent: "nfsync/test"})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.For(context.Background(), "s3://big-lists/lists")
	if err != nil {
		t.Fatal(err)
	}
	data, _, _, err := s.Fetch(context.Background(), "x.txt", "")
	if err != nil || string(data) != "10.0.0.0/8\n" {
		t.Fatalf("fetch: %q %v", data, err)
	}
	if gotPath != "/big-lists/lists/x.txt" {
		t.Errorf("path = %q", gotPath)
	}
}

func TestCache(t *testing.T) {
	isolateAWS(t)
	ctx := context.Background()
	dir := t.TempDir()
	c, err := open.NewCache(ctx, config.SourceConfig{Type: "file", URL: dir}, open.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := c.For(ctx, ""); err != nil || s != c.Main() {
		t.Fatalf("For(\"\") = %v, %v", s, err)
	}
	a, err := c.For(ctx, "https://cdn.example.com/lists/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.For(ctx, "https://cdn.example.com/lists/")
	if a != b {
		t.Error("override not memoized")
	}
	other, _ := c.For(ctx, "/srv/other")
	if other == a {
		t.Error("different overrides share a source")
	}
	if _, err := c.For(ctx, "ftp://x/"); err == nil {
		t.Error("ftp override accepted")
	}
	if _, err := open.NewCache(ctx, config.SourceConfig{Type: "ftp"}, open.Options{}); err == nil {
		t.Error("NewCache accepted ftp")
	}
}
