package consulsrc_test

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/consulsrc"
	"github.com/shadowdao/nfsync/internal/source/consulsrc/consultest"
)

func newSource(t *testing.T, srv *consultest.Server, prefix string, o consulsrc.Options) *consulsrc.Source {
	t.Helper()
	s, err := consulsrc.New("consul://"+srv.Addr()+"/"+prefix, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFetch(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	idx := srv.Set("nfsync/prod/config.json", []byte(`{"v":1}`))
	srv.Set("nfsync/prod/lists/a.txt", []byte("10.0.0.0/8\n"))
	s := newSource(t, srv, "nfsync/prod/", consulsrc.Options{})
	ctx := context.Background()

	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"v":1}` || etag != strconv.FormatUint(idx, 10) {
		t.Fatalf("Fetch = %q %q %v %v", data, etag, changed, err)
	}
	// Unchanged ModifyIndex: not changed, no data.
	data, etag2, changed, err := s.Fetch(ctx, "config.json", etag)
	if err != nil || changed || data != nil || etag2 != etag {
		t.Fatalf("conditional Fetch = %q %q %v %v", data, etag2, changed, err)
	}
	// Writing another key does not change this key's ETag.
	srv.Set("nfsync/prod/other", []byte("x"))
	if _, _, changed, _ := s.Fetch(ctx, "config.json", etag); changed {
		t.Error("unrelated write changed the ETag")
	}
	idx2 := srv.Set("nfsync/prod/config.json", []byte(`{"v":2}`))
	data, etag3, changed, err := s.Fetch(ctx, "config.json", etag)
	if err != nil || !changed || string(data) != `{"v":2}` || etag3 != strconv.FormatUint(idx2, 10) {
		t.Fatalf("Fetch after update = %q %q %v %v", data, etag3, changed, err)
	}
	if data, _, _, err := s.Fetch(ctx, "lists/a.txt", ""); err != nil || string(data) != "10.0.0.0/8\n" {
		t.Fatalf("list: %q %v", data, err)
	}
	if _, _, _, err := s.Fetch(ctx, "missing.json", ""); !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	for _, bad := range []string{"../x", "/abs", "a//b", ""} {
		if _, _, _, err := s.Fetch(ctx, bad, ""); err == nil {
			t.Errorf("Fetch(%q) accepted", bad)
		}
	}
	for _, r := range srv.Requests() {
		if strings.HasPrefix(r, "GET /v1/kv/nfsync/prod/config.json") && !strings.Contains(r, "raw") {
			t.Errorf("not a raw read: %s", r)
		}
	}
}

func TestFetchTooLarge(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	srv.Set("p/big", make([]byte, 2000))
	s := newSource(t, srv, "p/", consulsrc.Options{MaxBytes: 1000})
	if _, _, _, err := s.Fetch(context.Background(), "big", ""); err == nil || !strings.Contains(err.Error(), "exceeds 1000 bytes") {
		t.Fatalf("oversize: %v", err)
	}
}

func TestTokensAndACL(t *testing.T) {
	srv := consultest.New()
	srv.ReadToken = "read-secret"
	defer srv.Close()
	srv.Set("p/config.json", []byte("{}"))
	ctx := context.Background()

	// No token: 403 with a hint.
	s := newSource(t, srv, "p/", consulsrc.Options{})
	_, _, _, err := s.Fetch(ctx, "config.json", "")
	if err == nil || !strings.Contains(err.Error(), "permission denied") || !strings.Contains(err.Error(), "CONSUL_HTTP_TOKEN") {
		t.Fatalf("no token: %v", err)
	}
	if _, err := s.Watch(ctx, "config.json", ""); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("watch without token: %v", err)
	}

	// Token from CONSUL_HTTP_TOKEN.
	o := consulsrc.Options{}
	o.FromEnv(func(k string) string { return map[string]string{consulsrc.EnvToken: "read-secret"}[k] })
	if _, _, _, err := newSource(t, srv, "p/", o).Fetch(ctx, "config.json", ""); err != nil {
		t.Fatalf("env token: %v", err)
	}

	// A token file wins over the token and is re-read on every request.
	tf := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tf, []byte("wrong\n"), 0o600)
	o = consulsrc.Options{TokenFile: tf, Token: "read-secret"}
	s = newSource(t, srv, "p/", o)
	if _, _, _, err := s.Fetch(ctx, "config.json", ""); err == nil {
		t.Fatal("token file did not take precedence")
	}
	os.WriteFile(tf, []byte("read-secret\n"), 0o600)
	if _, _, _, err := s.Fetch(ctx, "config.json", ""); err != nil {
		t.Fatalf("rotated token file: %v", err)
	}
	os.WriteFile(tf, nil, 0o600)
	if _, _, _, err := s.Fetch(ctx, "config.json", ""); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty token file: %v", err)
	}

	// CONSUL_HTTP_TOKEN_FILE fills TokenFile; explicit settings win.
	o = consulsrc.Options{TokenFile: "/explicit"}
	o.FromEnv(func(k string) string {
		return map[string]string{consulsrc.EnvTokenFile: "/env", consulsrc.EnvCACert: "/ca.pem"}[k]
	})
	if o.TokenFile != "/explicit" || o.CAFile != "/ca.pem" {
		t.Fatalf("FromEnv: %+v", o)
	}
}

func TestDatacenter(t *testing.T) {
	srv := consultest.New()
	srv.Datacenter = "dc2"
	defer srv.Close()
	srv.Set("config.json", []byte("{}"))
	s := newSource(t, srv, "", consulsrc.Options{Datacenter: "dc2"})
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err != nil {
		t.Fatal(err)
	}
	if r := srv.Requests(); !strings.Contains(r[len(r)-1], "dc=dc2") {
		t.Errorf("request without dc: %v", r)
	}
	s = newSource(t, srv, "", consulsrc.Options{Datacenter: "dc9"})
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err == nil || !strings.Contains(err.Error(), "No path to datacenter") {
		t.Fatalf("unknown dc: %v", err)
	}
}

func TestTLSWithCAFile(t *testing.T) {
	srv := consultest.NewTLS()
	defer srv.Close()
	srv.Set("p/config.json", []byte("{}"))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)
	s, err := consulsrc.New("consul+https://"+srv.Addr()+"/p/", consulsrc.Options{CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err != nil {
		t.Fatalf("https with CA: %v", err)
	}
	// Without the CA the certificate is not trusted.
	s, _ = consulsrc.New("consul+https://"+srv.Addr()+"/p/", consulsrc.Options{})
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if _, err := consulsrc.New("consul+https://x/p/", consulsrc.Options{CAFile: ca + ".missing"}); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

func TestWatchBlockingQuery(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	idx := srv.Set("p/config.json", []byte("{}"))
	s := newSource(t, srv, "p/", consulsrc.Options{})
	ctx := context.Background()

	// Empty index: immediate, equals Fetch's ETag.
	got, err := s.Watch(ctx, "config.json", "")
	if err != nil || got != strconv.FormatUint(idx, 10) {
		t.Fatalf("Watch(\"\") = %q %v", got, err)
	}
	_, etag, _, _ := s.Fetch(ctx, "config.json", "")
	if etag != got {
		t.Fatalf("watch index %s != fetch etag %s", got, etag)
	}

	// Blocks until the key changes.
	type res struct {
		idx string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		i, err := s.Watch(wctx, "config.json", got)
		ch <- res{i, err}
	}()
	select {
	case r := <-ch:
		t.Fatalf("returned before a change: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	idx2 := srv.Set("p/config.json", []byte(`{"v":2}`))
	select {
	case r := <-ch:
		if r.err != nil || r.idx != strconv.FormatUint(idx2, 10) {
			t.Fatalf("after change: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocking query did not wake on change")
	}
	// The wait sent to Consul comes from the context deadline.
	reqs := srv.Requests()
	var blocking string
	for _, r := range reqs {
		if strings.Contains(r, "index=") {
			blocking = r
		}
	}
	if !strings.Contains(blocking, "index="+got) || !strings.Contains(blocking, "wait=27s") {
		t.Errorf("blocking request = %q, want index=%s and wait=27s (30s deadline)", blocking, got)
	}
}

func TestWatchWaitElapses(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	idx := strconv.FormatUint(srv.Set("p/config.json", []byte("{}")), 10)
	s := newSource(t, srv, "p/", consulsrc.Options{})
	// A 2.2s deadline gives a 1s wait: the query returns the same index
	// before the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	got, err := s.Watch(ctx, "config.json", idx)
	if err != nil || got != idx {
		t.Fatalf("Watch after wait = %q %v, want %s", got, err, idx)
	}
}

func TestWatchIndexResets(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	srv.Set("p/config.json", []byte("{}"))
	s := newSource(t, srv, "p/", consulsrc.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Index went backwards (e.g. snapshot restore): returned as is, so the
	// caller sees a change and blocks on the new value next. (Consul
	// answers such queries when the wait elapses; answer at once here.)
	srv.Spurious(true)
	low := uint64(5)
	srv.OverrideIndex(&low)
	got, err := s.Watch(ctx, "config.json", "500")
	if err != nil || got != "5" {
		t.Fatalf("backwards: %q %v", got, err)
	}
	// Index 0 is a Consul bug; treated as 1 so queries never spin.
	zero := uint64(0)
	srv.OverrideIndex(&zero)
	got, err = s.Watch(ctx, "config.json", "")
	if err == nil {
		t.Fatalf("index 0 on a plain read should be an error, got %q", got)
	}
	got, err = s.Watch(ctx, "config.json", "7")
	if err != nil || got != "1" {
		t.Fatalf("zero index: %q %v", got, err)
	}
	srv.OverrideIndex(nil)
}

func TestWatchMissingKey(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	s := newSource(t, srv, "p/", consulsrc.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	idx, err := s.Watch(ctx, "config.json", "")
	if err != nil || idx == "" {
		t.Fatalf("missing key: %q %v", idx, err)
	}
	done := make(chan string, 1)
	go func() {
		i, _ := s.Watch(ctx, "config.json", idx)
		done <- i
	}()
	time.Sleep(100 * time.Millisecond)
	created := srv.Set("p/config.json", []byte("{}"))
	select {
	case i := <-done:
		if i != strconv.FormatUint(created, 10) {
			t.Fatalf("index after create = %s, want %d", i, created)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not wake when the key was created")
	}
}

func TestWatchWait(t *testing.T) {
	if got := consulsrc.WatchWait(context.Background()); got != consulsrc.DefaultWatchWait {
		t.Errorf("no deadline: %v", got)
	}
	for _, tc := range []struct{ left, want time.Duration }{
		{5 * time.Minute, 280*time.Second + 250*time.Millisecond},
		{time.Hour, 10 * time.Minute},
		{500 * time.Millisecond, time.Second},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), tc.left)
		got := consulsrc.WatchWait(ctx)
		cancel()
		if d := got - tc.want; d > 50*time.Millisecond || d < -50*time.Millisecond {
			t.Errorf("left %v: wait %v, want ~%v", tc.left, got, tc.want)
		}
	}
}

// Without a cluster leader, reads fall back to ?stale (issue #1); with a
// leader they never use it.
func TestNoLeaderStaleFallback(t *testing.T) {
	srv := consultest.New()
	defer srv.Close()
	srv.Set("nfsync/prod/config.json", []byte(`{"v":1}`))
	s := newSource(t, srv, "nfsync/prod/", consulsrc.Options{})
	ctx := context.Background()
	if _, _, _, err := s.Fetch(ctx, "config.json", ""); err != nil {
		t.Fatal(err)
	}
	for _, r := range srv.Requests() {
		if strings.Contains(r, "stale") {
			t.Fatalf("stale read with a leader: %s", r)
		}
	}
	srv.NoLeader(true)
	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"v":1}` || etag == "" {
		t.Fatalf("Fetch without leader = %q %q %v %v", data, etag, changed, err)
	}
	if _, err := s.Watch(ctx, "config.json", ""); err != nil {
		t.Fatalf("Watch without leader: %v", err)
	}
}

// The Consul client never follows redirects: net/http would forward the
// X-Consul-Token header to whatever host a redirect names.
func TestNoRedirectTokenLeak(t *testing.T) {
	var leaked atomic.Value
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("X-Consul-Token"))
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	s, err := consulsrc.New("consul://"+strings.TrimPrefix(srv.URL, "http://")+"/p/", consulsrc.Options{Token: "s3cr3t"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Fetch(context.Background(), "config.json", ""); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want an HTTP 307 error", err)
	}
	if v := leaked.Load(); v != nil {
		t.Fatalf("redirect followed; token sent to another host: %q", v)
	}
}

// Response bodies echoed in errors cannot inject control characters
// (forged log lines, terminal escapes).
func TestStatusErrorSanitized(t *testing.T) {
	body := []byte("denied\nlevel=INFO msg=\"applied config\"\x1b[2J" + strings.Repeat("x", 300))
	msg := consulsrc.StatusError("GET", "k", &consulsrc.Response{Status: 500, Body: body}).Error()
	if strings.ContainsAny(msg, "\n\x1b") {
		t.Errorf("control characters in %q", msg)
	}
	if !strings.HasSuffix(msg, "...") || len(msg) > 300 {
		t.Errorf("not truncated: %d bytes", len(msg))
	}
}
