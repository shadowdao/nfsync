package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
