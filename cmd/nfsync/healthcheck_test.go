package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/report"
)

func TestHealthcheck(t *testing.T) {
	code := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()
	listen := strings.TrimPrefix(srv.URL, "http://")
	ctx := context.Background()

	if err := healthcheck(ctx, listen, false); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("503, ready: want error naming the status, got %v", err)
	}
	if err := healthcheck(ctx, listen, true); err != nil {
		t.Fatalf("503, live: %v", err)
	}
	code = http.StatusOK
	if err := healthcheck(ctx, listen, false); err != nil {
		t.Fatalf("200, ready: %v", err)
	}

	// Nothing listening: both fail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	for _, live := range []bool{false, true} {
		if err := healthcheck(ctx, closed, live); err == nil {
			t.Fatalf("no listener, live=%v: want error", live)
		}
	}
}

// An unspecified listen address is probed over loopback.
func TestHealthcheckUnspecifiedHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err := healthcheck(context.Background(), "0.0.0.0:"+port, false); err != nil {
		t.Fatal(err)
	}
}

// A redirect is not followed: the agent never redirects, so a 3xx means
// something else answers on the port, and it must not steer the probe
// (or the rollback self-check) to another URL.
func TestHealthcheckNoRedirect(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/healthz", http.StatusFound)
	}))
	defer srv.Close()
	listen := strings.TrimPrefix(srv.URL, "http://")
	if err := healthcheck(context.Background(), listen, false); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("redirect: want 302 error, got %v", err)
	}
	if err := fetchStatus(listen, io.Discard); err == nil {
		t.Fatal("status: redirect accepted")
	}
	if hit {
		t.Fatal("redirect followed")
	}
}

// Without a caller deadline the self-check still gives up.
func TestSelfHealthCheckDefaultTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // accepts (backlog) but never answers
	defer func(d time.Duration) { selfHealthCheckTimeout = d }(selfHealthCheckTimeout)
	selfHealthCheckTimeout = 200 * time.Millisecond
	start := time.Now()
	if err := selfHealthCheck(ln.Addr().String())(context.Background()); err == nil {
		t.Fatal("want timeout error")
	}
	if d := time.Since(start); d > selfHealthCheckTimeout+5*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestStatusServerLimits(t *testing.T) {
	s := newStatusServer("127.0.0.1:0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 ||
		s.MaxHeaderBytes <= 0 || s.MaxHeaderBytes > 64<<10 {
		t.Fatalf("server limits not set: %+v", s)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for in, want := range map[string]bool{
		"127.0.0.1:9180": true, "[::1]:9180": true, "localhost:9180": true,
		"0.0.0.0:9180": false, ":9180": false, "[::]:9180": false, "10.0.0.1:9180": false, "bad": false,
	} {
		if got := isLoopbackListen(in); got != want {
			t.Errorf("isLoopbackListen(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestFetchStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, `{"configured":true}`)
	}))
	defer srv.Close()
	var b strings.Builder
	if err := fetchStatus(strings.TrimPrefix(srv.URL, "http://"), &b); err != nil || b.String() != `{"configured":true}` {
		t.Fatalf("got %q, %v", b.String(), err)
	}
}

// The rollback self-check passes a 503 caused only by the proxy (it has not
// acknowledged the config, e.g. it is not running); any other 503 fails.
func TestRollbackHealthCheckIgnoresProxy(t *testing.T) {
	rep := report.New("test")
	rep.Update(func(s *report.Status) {
		s.Configured = true
		s.Proxy = &report.ProxyStatus{Enabled: true}
	})
	srv := httptest.NewServer(rep.Handler())
	defer srv.Close()
	listen := strings.TrimPrefix(srv.URL, "http://")
	ctx := context.Background()
	if err := healthcheck(ctx, listen, false); err == nil {
		t.Fatal("healthcheck passed while the proxy has not acknowledged")
	}
	if err := rollbackHealthCheck(listen)(ctx); err != nil {
		t.Fatalf("rollback self-check failed because of the proxy: %v", err)
	}
	rep.Update(func(s *report.Status) { s.Configured = false })
	if err := rollbackHealthCheck(listen)(ctx); err == nil {
		t.Fatal("rollback self-check passed an unconfigured agent")
	}
}
