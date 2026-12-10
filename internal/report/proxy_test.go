package report

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyHealthStatusMetrics(t *testing.T) {
	r := New("test")
	h := r.Handler()
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		return w
	}
	r.Update(func(s *Status) {
		s.Configured = true
		s.Enforcement = EnforcementClosed
		s.Proxy = &ProxyStatus{Enabled: true, HandoffPath: "/run/nfsync/proxy/config.json"}
	})
	// Filter applied but the proxy has not acknowledged: an LB must not
	// send traffic.
	w := get("/healthz")
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "not acknowledged") ||
		w.Header().Get(ProxyHealthHeader) == "" {
		t.Fatalf("healthz without proxy config: %d %s", w.Code, w.Body)
	}
	// The process description comes from the probe, at snapshot time.
	age := 1.5
	r.SetProxyProcess(func() *ProxyProcess {
		return &ProxyProcess{Running: false, Reason: "proxy not running (no /run/nfsync-proxy/status.json)", HeartbeatAgeSeconds: &age}
	})
	if w := get("/healthz"); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "proxy not running") {
		t.Fatalf("healthz with proxy not running: %d %s", w.Code, w.Body)
	}
	r.SetProxyProcess(func() *ProxyProcess {
		return &ProxyProcess{Running: true, PID: 42, Version: "v0.3.0", HeartbeatAgeSeconds: &age}
	})
	var b strings.Builder
	r.WriteMetrics(&b)
	if !strings.Contains(b.String(), "\nnfsync_proxy_applied 0\n") || strings.Contains(b.String(), "nfsync_proxy_config_version") {
		t.Fatalf("metrics before apply:\n%s", b.String())
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r.ObserveProxyHandoff(ProxyHandoffApplied)
	r.ObserveProxyHandoff(ProxyHandoffApplied)
	r.ObserveProxyHandoff(ProxyHandoffRejected)
	r.Update(func(s *Status) {
		p := s.Proxy
		p.Applied, p.ConfigVersion, p.ConfigHash, p.AppliedAt = true, 9, "abc", &now
		p.Listeners = []ProxyListener{{Name: "web", Port: 443, Backend: "app", ProxyFiltering: true}}
		p.LastHandoff, p.LastHandoffResult = &now, ProxyHandoffApplied
	})
	if c := get("/healthz").Code; c != http.StatusOK {
		t.Fatalf("healthz with proxy config = %d", c)
	}
	var s Status
	if err := json.Unmarshal(get("/status").Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Proxy == nil || !s.Proxy.Applied || s.Proxy.ConfigVersion != 9 || len(s.Proxy.Listeners) != 1 ||
		s.Proxy.HandoffPath != "/run/nfsync/proxy/config.json" || s.Proxy.LastHandoffResult != "applied" {
		t.Fatalf("status proxy: %+v", s.Proxy)
	}
	if p := s.Proxy.Process; p == nil || !p.Running || p.PID != 42 || p.Version != "v0.3.0" || *p.HeartbeatAgeSeconds != 1.5 {
		t.Fatalf("status proxy process: %+v", s.Proxy.Process)
	}
	raw := get("/status").Body.String()
	for _, want := range []string{`"proxy_filtering": true`, `"handoff_path"`, `"last_handoff"`, `"heartbeat_age_seconds": 1.5`} {
		if !strings.Contains(raw, want) {
			t.Errorf("/status lacks %s:\n%s", want, raw)
		}
	}
	b.Reset()
	r.WriteMetrics(&b)
	for _, want := range []string{
		"\nnfsync_proxy_applied 1\n",
		"\nnfsync_proxy_config_version 9\n",
		"\nnfsync_proxy_listeners 1\n",
		"\nnfsync_proxy_handoff_total{result=\"applied\"} 2\n",
		"\nnfsync_proxy_handoff_total{result=\"rejected\"} 1\n",
		"\nnfsync_proxy_handoff_total{result=\"not_running\"} 0\n",
		"# TYPE nfsync_proxy_handoff_total counter\n",
		"\nnfsync_proxy_last_handoff_timestamp_seconds 1.7967312e+09\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, b.String())
		}
	}

	// Filter mode with an ignored stanza: healthy, no proxy metrics.
	r.Update(func(s *Status) { s.Proxy = &ProxyStatus{Ignored: true} })
	if c := get("/healthz").Code; c != http.StatusOK {
		t.Fatalf("filter mode healthz = %d", c)
	}
	b.Reset()
	r.WriteMetrics(&b)
	if strings.Contains(b.String(), "nfsync_proxy_") {
		t.Fatalf("proxy metrics in filter mode:\n%s", b.String())
	}
}
