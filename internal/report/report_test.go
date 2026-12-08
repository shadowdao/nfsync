package report

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHealthAndStatus(t *testing.T) {
	r := New("test")
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return base.Add(90 * time.Second) }
	h := r.Handler()

	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		return w
	}
	if c := get("/healthz").Code; c != http.StatusServiceUnavailable {
		t.Fatalf("baseline healthz = %d, want 503", c)
	}
	r.Update(func(s *Status) {
		s.Configured = true
		s.Enforcement = EnforcementClosed
		s.ConfigVersion = 7
		s.SourceLastSuccess = &base
	})
	if c := get("/healthz").Code; c != http.StatusOK {
		t.Fatalf("configured healthz = %d, want 200", c)
	}
	var s Status
	if err := json.Unmarshal(get("/status").Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	if s.StaleSeconds != 90 || s.ConfigVersion != 7 || s.Enforcement != "closed" {
		t.Fatalf("status = %+v", s)
	}
}
