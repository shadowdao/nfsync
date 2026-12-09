package report

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	cases := []struct{ in, want string }{
		{"no url here", "no url here"},
		{`source: GET https://user:secret@example.com/cfg/config.json: Get "https://user:secret@example.com/cfg/config.json": EOF`,
			`source: GET https://REDACTED@example.com/cfg/config.json: Get "https://REDACTED@example.com/cfg/config.json": EOF`},
		{`Get "https://bucket.s3.amazonaws.com/config.json?X-Amz-Signature=abc&X-Amz-Credential=AKIA": 403`,
			`Get "https://bucket.s3.amazonaws.com/config.json?REDACTED": 403`},
		{"consul+https://tok@consul:8501/v1/kv/x?token=t#frag end", "consul+https://REDACTED@consul:8501/v1/kv/x?REDACTED#REDACTED end"},
		{"http://a:p@ss@host/x", "http://REDACTED@host/x"},
		{"file:///etc/nfsync/config.json", "file:///etc/nfsync/config.json"},
	}
	for _, c := range cases {
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
	if got := redactError(strings.Repeat("x", 3*maxErrorLen)); len(got) > maxErrorLen+32 {
		t.Errorf("redactError did not truncate: %d bytes", len(got))
	}
}

// Credentials in error strings never reach /status, whichever field holds
// them, and the stored state is not modified.
func TestStatusRedactsCredentials(t *testing.T) {
	const secret = "s3cr3t"
	u := "https://user:" + secret + "@src.example/config.json?token=" + secret
	r := New("test")
	r.SetError(errors.New("source: GET " + u + ": 500"))
	r.Update(func(s *Status) {
		s.Warnings = []string{"see " + u}
		s.LastRollback = &RollbackEvent{Reason: "check " + u}
		s.Revocation = &RevocationStatus{LastRun: &RevocationRun{Errors: []string{u}}}
		s.Proxy = &ProxyStatus{Enabled: true, LastError: u}
	})
	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
	body := w.Body.String()
	if strings.Contains(body, secret) {
		t.Fatalf("/status leaks the secret:\n%s", body)
	}
	var s Status
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.LastError, "https://REDACTED@src.example/config.json?REDACTED") {
		t.Fatalf("last_error = %q", s.LastError)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !strings.Contains(r.st.LastError, secret) || !strings.Contains(r.st.LastRollback.Reason, secret) {
		t.Fatal("Snapshot modified the stored status")
	}
}

func TestHandlerMethodsPathsHeaders(t *testing.T) {
	r := New("test")
	h := r.Handler()
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{http.MethodGet, "/status", 200},
		{http.MethodHead, "/status", 200},
		{http.MethodGet, "/metrics", 200},
		{http.MethodGet, "/healthz", 503},
		{http.MethodPost, "/status", 405},
		{http.MethodPut, "/healthz", 405},
		{http.MethodDelete, "/metrics", 405},
		{http.MethodGet, "/", 404},
		{http.MethodGet, "/debug/pprof/", 404},
		{http.MethodGet, "/debug/vars", 404},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
		if w.Code != c.code {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, w.Code, c.code)
		}
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s %s: X-Content-Type-Options = %q", c.method, c.path, got)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s: Cache-Control = %q", c.method, c.path, got)
		}
	}
}

// A label value with a newline, quote or backslash cannot inject a series.
func TestMetricsLabelInjection(t *testing.T) {
	r := New("v\"1\n" + `nfsync_configured 1`)
	r.Update(func(s *Status) {
		s.Policies = []PolicyStatus{{Name: "p\"} 1\nnfsync_fake 1\n#", State: "enforcing"}}
	})
	var b strings.Builder
	if err := r.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "nfsync_fake") || l == "nfsync_configured 1" {
			t.Fatalf("injected line %q in:\n%s", l, b.String())
		}
	}
}
