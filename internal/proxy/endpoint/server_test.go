package endpoint_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/endpoint"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

var (
	_ proxy.Metrics   = (*endpoint.Metrics)(nil)
	_ backend.Metrics = (*endpoint.Metrics)(nil)
)

type fakeSource struct {
	healthy atomic.Bool
}

func (s *fakeSource) Healthy() (bool, string) {
	if s.healthy.Load() {
		return true, ""
	}
	return false, "no config from the agent in this boot"
}

func (s *fakeSource) Status() any {
	return map[string]any{"listeners": []string{"api"}, "version": 7}
}

func (s *fakeSource) Gauges() endpoint.Gauges {
	return endpoint.Gauges{Active: map[string]int{"api": 2}, ListenerStates: map[string]string{"api": "enforcing"}, Version: "test"}
}

// start serves the endpoint on 127.0.0.1:0 and returns its address.
func start(t *testing.T, src endpoint.Source, headerTimeout time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	h := endpoint.NewMetrics().Handler(src)
	go func() { done <- endpoint.Serve(ctx, endpoint.WrapOptionalProxy(ln, headerTimeout), h) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return ln.Addr().String()
}

// rawGet writes prefix and a GET request on a new TCP connection and
// reads the response.
func rawGet(t *testing.T, addr string, prefix []byte, path string) (*http.Response, string, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req := "GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	if _, err := c.Write(append(append([]byte(nil), prefix...), req...)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp, string(body), err
}

func v2Local(tlv []byte) []byte {
	h := proxyproto.AppendV2Local(nil)
	h = append(h, tlv...)
	h[14], h[15] = byte(len(tlv)>>8), byte(len(tlv))
	return h
}

func TestHealthzThroughOptionalHeader(t *testing.T) {
	src := &fakeSource{}
	src.healthy.Store(true)
	addr := start(t, src, 2*time.Second)
	v2, err := proxyproto.AppendV2(nil, netip.MustParseAddrPort("198.51.100.7:51544"), netip.MustParseAddrPort("10.0.0.1:9181"))
	if err != nil {
		t.Fatal(err)
	}
	for name, prefix := range map[string][]byte{
		"none":         nil,
		"v1":           []byte("PROXY TCP4 198.51.100.7 10.0.0.1 51544 9181\r\n"),
		"v2_proxy":     v2,
		"v2_local":     v2Local(nil), // the NLB health check
		"v2_local_tlv": v2Local([]byte{proxyproto.TypeNOOP, 0, 2, 0, 0}),
	} {
		t.Run(name, func(t *testing.T) {
			resp, body, err := rawGet(t, addr, prefix, "/healthz")
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 || body != "ok\n" {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
		})
	}
}

func TestMalformedHeaderCloses(t *testing.T) {
	addr := start(t, &fakeSource{}, 2*time.Second)
	bad := v2Local(nil)
	bad[13] = 0x77 // unknown family
	for name, prefix := range map[string][]byte{"v1": []byte("PROXY FOO\r\n"), "v2": bad} {
		t.Run(name, func(t *testing.T) {
			if resp, body, err := rawGet(t, addr, prefix, "/healthz"); err == nil {
				t.Fatalf("got a response: %d %q", resp.StatusCode, body)
			}
		})
	}
}

func TestSlowHeaderTimesOut(t *testing.T) {
	addr := start(t, &fakeSource{}, 200*time.Millisecond)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(proxyproto.AppendV2Local(nil)[:13])
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	startT := time.Now()
	n, err := c.Read(make([]byte, 1))
	if err == nil || n != 0 {
		t.Fatalf("read %d, %v; want the connection closed", n, err)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection was not closed by the header timeout")
	}
	if d := time.Since(startT); d > 3*time.Second {
		t.Fatalf("closed after %v", d)
	}
}

func TestAcceptNotBlockedBySilentClient(t *testing.T) {
	src := &fakeSource{}
	src.healthy.Store(true)
	addr := start(t, src, 5*time.Second)
	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(50 * time.Millisecond) // let the server accept it
	begin := time.Now()
	resp, body, err := rawGet(t, addr, nil, "/healthz")
	if err != nil || resp.StatusCode != 200 || body != "ok\n" {
		t.Fatalf("got %v %q %v", resp, body, err)
	}
	if d := time.Since(begin); d > 2*time.Second {
		t.Fatalf("request took %v", d)
	}
}

func TestHandler(t *testing.T) {
	src := &fakeSource{}
	addr := start(t, src, time.Second)
	base := "http://" + addr
	client := &http.Client{Timeout: 5 * time.Second}

	check := func(t *testing.T, resp *http.Response) {
		t.Helper()
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q", got)
		}
	}
	get := func(t *testing.T, method, path string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, base+path, strings.NewReader(""))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		check(t, resp)
		return resp, string(b)
	}

	t.Run("healthz_503", func(t *testing.T) {
		resp, body := get(t, "GET", "/healthz")
		if resp.StatusCode != 503 || body != "no config from the agent in this boot\n" {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
	})
	t.Run("healthz_200", func(t *testing.T) {
		src.healthy.Store(true)
		defer src.healthy.Store(false)
		resp, body := get(t, "GET", "/healthz")
		if resp.StatusCode != 200 || body != "ok\n" {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
	})
	t.Run("head", func(t *testing.T) {
		src.healthy.Store(true)
		defer src.healthy.Store(false)
		resp, body := get(t, "HEAD", "/healthz")
		if resp.StatusCode != 200 || body != "" {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
	})
	t.Run("post", func(t *testing.T) {
		for _, p := range []string{"/healthz", "/status", "/metrics"} {
			if resp, _ := get(t, "POST", p); resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("POST %s: %d", p, resp.StatusCode)
			}
		}
	})
	t.Run("not_found", func(t *testing.T) {
		if resp, _ := get(t, "GET", "/debug/pprof/"); resp.StatusCode != 404 {
			t.Fatalf("got %d", resp.StatusCode)
		}
	})
	t.Run("status", func(t *testing.T) {
		resp, body := get(t, "GET", "/status")
		var doc map[string]any
		if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &doc) != nil || doc["version"] != 7.0 {
			t.Fatalf("got %d %q", resp.StatusCode, body)
		}
		if !strings.Contains(body, "\n  \"listeners\"") {
			t.Errorf("not indented: %q", body)
		}
	})
	t.Run("metrics", func(t *testing.T) {
		resp, body := get(t, "GET", "/metrics")
		if ct := resp.Header.Get("Content-Type"); ct != endpoint.MetricsContentType {
			t.Errorf("Content-Type = %q", ct)
		}
		if !strings.Contains(body, `nfsync_proxy_active_connections{listener="api"} 2`) {
			t.Fatalf("metrics:\n%s", body)
		}
	})
}

func TestServeReturnsOnCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- endpoint.Serve(ctx, ln, http.NotFoundHandler()) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
	}
	if _, err := net.Dial("tcp", ln.Addr().String()); err == nil {
		t.Fatal("listener still open")
	}
}
