package report

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Strict validator for the text exposition format 0.0.4 as this package
// writes it: every family has HELP then TYPE then at least one sample, a
// family's lines are contiguous, families appear once and sorted, sample
// lines are sorted within a family, label values are correctly escaped,
// counters end in _total, values parse as floats, no timestamps.
var (
	helpLine   = regexp.MustCompile(`^# HELP ([a-zA-Z_:][a-zA-Z0-9_:]*) ((?:[^\\\n]|\\\\|\\n)*)$`)
	typeLine   = regexp.MustCompile(`^# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) (counter|gauge|untyped)$`)
	sampleLine = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\\\|\\"|\\n)*"(?:,[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\\\|\\"|\\n)*")*)?\})? (\S+)$`)
	labelPair  = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)
)

type parsedFamily struct {
	typ     string
	samples map[string]float64 // label string (as written, incl. braces) -> value
}

// parseExposition validates text strictly and returns the families.
func parseExposition(t *testing.T, text string) map[string]*parsedFamily {
	t.Helper()
	if text != "" && !strings.HasSuffix(text, "\n") {
		t.Fatalf("output does not end in a newline")
	}
	fams := map[string]*parsedFamily{}
	var order []string
	var cur string
	var state int // 0: expect HELP, 1: expect TYPE, 2: in samples
	var prevSample string
	for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		fail := func(f string, a ...any) { t.Fatalf("line %d %q: %s", i+1, line, fmt.Sprintf(f, a...)) }
		if m := helpLine.FindStringSubmatch(line); m != nil {
			if state == 1 || (state == 2 && fams[cur] != nil && len(fams[cur].samples) == 0) {
				fail("HELP without preceding samples")
			}
			if _, dup := fams[m[1]]; dup {
				fail("family %s repeated", m[1])
			}
			cur, state, prevSample = m[1], 1, ""
			fams[cur] = &parsedFamily{samples: map[string]float64{}}
			order = append(order, cur)
			continue
		}
		if m := typeLine.FindStringSubmatch(line); m != nil {
			if state != 1 || m[1] != cur {
				fail("TYPE not directly after its HELP")
			}
			if m[2] == "counter" && !strings.HasSuffix(cur, "_total") {
				fail("counter without _total")
			}
			fams[cur].typ, state = m[2], 2
			continue
		}
		if strings.HasPrefix(line, "#") {
			fail("unexpected comment")
		}
		m := sampleLine.FindStringSubmatch(line)
		if m == nil {
			fail("malformed sample line")
		}
		if state != 2 || m[1] != cur {
			fail("sample outside its family (%s)", cur)
		}
		if line <= prevSample {
			fail("samples not strictly sorted")
		}
		prevSample = line
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil && m[3] != "+Inf" && m[3] != "-Inf" && m[3] != "NaN" {
			fail("bad value: %v", err)
		}
		if fams[cur].typ == "counter" && v < 0 {
			fail("negative counter")
		}
		fams[cur].samples[m[2]] = v
	}
	if state == 1 || (cur != "" && len(fams[cur].samples) == 0) {
		t.Fatalf("last family %s has no samples", cur)
	}
	if !sort.StringsAreSorted(order) {
		t.Fatalf("families not sorted: %v", order)
	}
	return fams
}

func TestExpositionEscapingAndOrder(t *testing.T) {
	var buf bytes.Buffer
	err := writeExposition(&buf, []family{
		{name: "z_total", help: "Z.", typ: typeCounter, samples: []sample{{value: 3}}},
		{name: "a_gauge", help: "Back\\slash and\nnewline.", typ: typeGauge, samples: []sample{
			{labels: []string{"k", "b"}, value: 2},
			{labels: []string{"k", "a \"q\" \\ \n"}, value: 1.5},
		}},
		{name: "empty", help: "omitted", typ: typeGauge},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `# HELP a_gauge Back\\slash and\nnewline.
# TYPE a_gauge gauge
a_gauge{k="a \"q\" \\ \n"} 1.5
a_gauge{k="b"} 2
# HELP z_total Z.
# TYPE z_total counter
z_total 3
`
	if buf.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
	parseExposition(t, buf.String())
	m := labelPair.FindStringSubmatch(`k="a \"q\" \\ \n"`)
	if m == nil || m[2] != `a \"q\" \\ \n` {
		t.Fatalf("label pair regexp: %q", m)
	}
}

func TestExpositionValues(t *testing.T) {
	for v, want := range map[float64]string{0: "0", 1: "1", 0.25: "0.25", 1e21: "1e+21", 1765195200.5: "1.7651952005e+09"} {
		if got := formatValue(v); got != want {
			t.Errorf("formatValue(%v) = %q, want %q", v, got, want)
		}
	}
}

func TestExpositionPanicsOnBadNames(t *testing.T) {
	for _, f := range []family{
		{name: "bad-name", typ: typeGauge, samples: []sample{{value: 1}}},
		{name: "c", typ: typeCounter, samples: []sample{{value: 1}}},
		{name: "g", typ: typeGauge, samples: []sample{{labels: []string{"__x", "v"}}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%+v: no panic", f)
				}
			}()
			writeExposition(&bytes.Buffer{}, []family{f})
		}()
	}
}

func TestMetricsEndpoint(t *testing.T) {
	r := New("1.2.3")
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return base.Add(90 * time.Second) }
	h := r.Handler()
	scrape := func() map[string]*parsedFamily {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != MetricsContentType {
			t.Fatalf("GET /metrics: %d %q", w.Code, w.Header().Get("Content-Type"))
		}
		return parseExposition(t, w.Body.String())
	}

	// Baseline.
	m := scrape()
	if v := m["nfsync_configured"].samples[""]; v != 0 {
		t.Fatalf("configured = %v", v)
	}
	if m["nfsync_enforcement"].samples[`{mode="baseline"}`] != 1 || m["nfsync_enforcement"].samples[`{mode="closed"}`] != 0 {
		t.Fatalf("enforcement = %v", m["nfsync_enforcement"].samples)
	}
	for _, absent := range []string{"nfsync_config_version", "nfsync_stale_seconds", "nfsync_policy_state", "nfsync_list_prefixes"} {
		if m[absent] != nil {
			t.Errorf("%s present in baseline", absent)
		}
	}
	if m["nfsync_reconcile_total"].samples[`{result="error"}`] != 0 || m["nfsync_apply_total"].typ != "counter" {
		t.Fatalf("zero counters missing: %+v", m["nfsync_reconcile_total"])
	}
	bi := m["nfsync_build_info"]
	if len(bi.samples) != 1 {
		t.Fatalf("build_info = %v", bi.samples)
	}
	for k := range bi.samples {
		if !strings.Contains(k, `version="1.2.3"`) || !strings.Contains(k, `goversion="go`) {
			t.Fatalf("build_info labels %s", k)
		}
	}

	// Configured, with events.
	errAt := base.Add(time.Minute)
	r.Update(func(s *Status) {
		s.Configured, s.ConfigVersion, s.Enforcement = true, 7, EnforcementOpen
		s.AppliedAt, s.SourceLastSuccess, s.LastErrorAt, s.LastError = &base, &base, &errAt, "x"
		s.Policies = []PolicyStatus{{Name: "web", State: "failed_open"}, {Name: `a"b`, State: "enforcing"}}
		s.Lists = []ListStatus{{Name: "block", V4: 3, V6: 1}}
		s.Warnings = []string{"w1", "w2"}
		s.Rollbacks, s.DriftEvents = 2, 1
		s.Revocation = &RevocationStatus{Enabled: true, Conntrack: Capability{Supported: true}}
	})
	r.IncReconcile(ReconcileSuccess, time.Second)
	r.IncReconcile(ReconcileUnchanged, time.Second)
	r.IncReconcile(ReconcileUnchanged, time.Second)
	r.ObserveApply("elements", 250*time.Millisecond)
	r.ObserveApply("", 500*time.Millisecond)
	r.ObserveRevocation(&RevocationRun{FlowsKilled: 4, SocketsKilled: 1,
		Policies: []PolicyRevocation{{Name: "web", Skipped: "max_kills"}, {Name: "db"}}})
	m = scrape()
	checks := map[string]float64{
		"nfsync_configured":                                     1,
		"nfsync_config_version":                                 7,
		"nfsync_stale_seconds":                                  90,
		"nfsync_warnings":                                       2,
		"nfsync_rollbacks_total":                                2,
		"nfsync_drift_events_total":                             1,
		"nfsync_revoked_flows_total":                            4,
		"nfsync_revoked_sockets_total":                          1,
		"nfsync_apply_duration_seconds":                         0.5,
		"nfsync_apply_seconds_total":                            0.75,
		"nfsync_config_applied_timestamp_seconds":               float64(base.Unix()),
		"nfsync_source_last_success_timestamp_seconds":          float64(base.Unix()),
		"nfsync_last_error_timestamp_seconds":                   float64(errAt.Unix()),
		`nfsync_enforcement{mode="open"}`:                       1,
		`nfsync_enforcement{mode="closed"}`:                     0,
		`nfsync_policy_state{policy="web",state="failed_open"}`: 1,
		`nfsync_policy_state{policy="web",state="enforcing"}`:   0,
		`nfsync_policy_state{policy="a\"b",state="enforcing"}`:  1,
		`nfsync_list_prefixes{list="block",family="ipv4"}`:      3,
		`nfsync_list_prefixes{list="block",family="ipv6"}`:      1,
		`nfsync_reconcile_total{result="success"}`:              1,
		`nfsync_reconcile_total{result="unchanged"}`:            2,
		`nfsync_apply_total{mode="elements"}`:                   1,
		`nfsync_apply_total{mode="full"}`:                       1,
		`nfsync_apply_total{mode="noop"}`:                       0,
		`nfsync_revocation_skipped_total{policy="web"}`:         1,
		`nfsync_revocation_capability{method="conntrack"}`:      1,
		`nfsync_revocation_capability{method="sockets"}`:        0,
	}
	for k, want := range checks {
		name, labels, _ := strings.Cut(k, "{")
		if labels != "" {
			labels = "{" + labels
		}
		f := m[name]
		if f == nil {
			t.Errorf("%s missing", name)
			continue
		}
		if got, ok := f.samples[labels]; !ok || got != want {
			t.Errorf("%s = %v (present %v), want %v", k, got, ok, want)
		}
	}
	if _, ok := m["nfsync_revocation_skipped_total"].samples[`{policy="db"}`]; ok {
		t.Errorf("policy without a skip counted")
	}
}

func TestMetricsConcurrent(t *testing.T) {
	r := New("t")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			r.IncReconcile(ReconcileSuccess, time.Millisecond)
			r.ObserveApply("full", time.Millisecond)
			r.Update(func(s *Status) { s.Configured = true; s.Policies = []PolicyStatus{{Name: "p", State: "enforcing"}} })
		}
	}()
	for i := 0; i < 50; i++ {
		var buf bytes.Buffer
		if err := r.WriteMetrics(&buf); err != nil {
			t.Fatal(err)
		}
		parseExposition(t, buf.String())
	}
	<-done
}
