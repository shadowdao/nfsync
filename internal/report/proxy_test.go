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
		s.Proxy = &ProxyStatus{Enabled: true, ConfigPath: "/etc/haproxy/nfsync/current/haproxy.cfg"}
	})
	// Filter applied but HAProxy not yet: an LB must not send traffic.
	if w := get("/healthz"); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "proxy") {
		t.Fatalf("healthz without proxy config: %d %s", w.Code, w.Body)
	}
	var b strings.Builder
	r.WriteMetrics(&b)
	if !strings.Contains(b.String(), "\nnfsync_proxy_applied 0\n") || strings.Contains(b.String(), "nfsync_proxy_config_version") {
		t.Fatalf("metrics before apply:\n%s", b.String())
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r.ObserveProxyReloads(2, 1)
	r.ObserveProxyReloads(1, 0)
	r.Update(func(s *Status) {
		p := s.Proxy
		p.Applied, p.ConfigVersion, p.ConfigHash, p.AppliedAt = true, 9, "abc", &now
		p.Listeners = []ProxyListener{{Name: "web", Port: 443, Backend: "app"}}
		p.LastReload, p.LastReloadResult = &now, ProxyReloadSuccess
	})
	if c := get("/healthz").Code; c != http.StatusOK {
		t.Fatalf("healthz with proxy config = %d", c)
	}
	var s Status
	if err := json.Unmarshal(get("/status").Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.Proxy == nil || !s.Proxy.Applied || s.Proxy.ConfigVersion != 9 || len(s.Proxy.Listeners) != 1 {
		t.Fatalf("status proxy: %+v", s.Proxy)
	}
	b.Reset()
	r.WriteMetrics(&b)
	for _, want := range []string{
		"\nnfsync_proxy_applied 1\n",
		"\nnfsync_proxy_config_version 9\n",
		"\nnfsync_proxy_listeners 1\n",
		"\nnfsync_proxy_reload_total{result=\"success\"} 2\n",
		"\nnfsync_proxy_reload_total{result=\"error\"} 1\n",
		"# TYPE nfsync_proxy_reload_total counter\n",
		"\nnfsync_proxy_last_reload_timestamp_seconds 1.7967312e+09\n",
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
