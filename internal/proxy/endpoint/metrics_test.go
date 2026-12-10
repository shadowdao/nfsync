package endpoint

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

func fixedObservations() (*Metrics, Gauges) {
	m := NewMetrics()
	m.Connection("api", "allow")
	m.Connection("api", "allow")
	m.Connection("api", "deny")
	m.Connection("api", "something-new") // counted as other
	m.Connection("ssh", "bad_header")
	m.Closed("api", 5120, 880213, 61234*time.Millisecond)
	m.Closed("api", 10, 20, 500*time.Millisecond)
	m.Closed("api", 1, 1, 2*time.Hour)
	m.HeaderError("ssh", "timeout")
	m.HeaderError("ssh", "bad_v1")
	m.HeaderError("ssh", "")
	m.Revoked("api", 3)
	m.Revoked("api", 0)
	m.RevocationSkipped("api")
	m.LimitReached("api", "listener")
	m.LimitReached("ssh", "global")
	m.Panic()
	m.HealthCheck("api", "api-1", backend.CheckOK)
	m.HealthCheck("api", "api-1", backend.CheckOK)
	m.HealthCheck("api", "api-2", backend.CheckFail)
	m.ConnectError("api", "api-2", backend.ReasonRefused)
	m.ConnectError("db", "db-1", "weird")
	m.ConnectLatency("api", 1800*time.Microsecond)
	m.ConnectLatency("api", 500*time.Microsecond) // exactly on a bound: le is inclusive
	m.ConnectLatency("api", 7*time.Second)
	m.DNSError("db", "db-1")
	m.QueueTimeout("api")
	m.QueueTimeout("api")
	m.Queued("api", 3)
	m.Queued("db", 2)
	m.Queued("db", 0)   // back to none
	m.Queued("gone", 1) // a backend no longer in the status

	g := Gauges{
		Active:         map[string]int{"api": 4, "ssh": 0},
		ListenerStates: map[string]string{"api": "enforcing", "ssh": "failed_closed_new"},
		Backends: []backend.BackendStatus{
			{Name: "api", Servers: []backend.ServerStatus{{Name: "api-1", Up: true, Eligible: true}, {Name: "api-2"}}},
			{Name: "db", Servers: []backend.ServerStatus{{Name: "db-1", Up: true, Eligible: false}}},
		},
		Config:           &ConfigInfo{ManifestVersion: 143, Hash: "sha256:abc", AppliedAt: time.Unix(1765275302, 500e6)},
		EventsSuppressed: 12,
		StartTime:        time.Unix(1765270000, 0),
		Version:          "0.3.0",
	}
	return m, g
}

func TestMetricsGolden(t *testing.T) {
	m, g := fixedObservations()
	var buf bytes.Buffer
	if err := m.WriteText(&buf, g); err != nil {
		t.Fatal(err)
	}
	got := strings.ReplaceAll(buf.String(), `goversion="`+runtime.Version()+`"`, `goversion="GOVERSION"`)

	// Deterministic: a second scrape is identical.
	var again bytes.Buffer
	m.WriteText(&again, g)
	if again.String() != buf.String() {
		t.Fatal("output differs between scrapes")
	}

	path := filepath.Join("testdata", "metrics.txt")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if got != string(want) {
		t.Errorf("metrics differ from %s (run with -update):\n%s", path, got)
	}
}

func TestMetricsEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := NewMetrics().WriteText(&buf, Gauges{}); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, absent := range []string{"nfsync_proxy_config_info", "nfsync_proxy_config_applied_timestamp_seconds",
		"nfsync_proxy_start_time_seconds", "nfsync_proxy_connections_total"} {
		if strings.Contains(s, absent) {
			t.Errorf("%s present before any config:\n%s", absent, s)
		}
	}
	if !strings.Contains(s, "nfsync_proxy_panics_total 0\n") {
		t.Errorf("missing panics counter:\n%s", s)
	}
}

func TestLabelEscaping(t *testing.T) {
	m := NewMetrics()
	name := "a\"b\\c\nd"
	m.Connection(name, "allow")
	var buf bytes.Buffer
	m.WriteText(&buf, Gauges{})
	want := `nfsync_proxy_connections_total{listener="a\"b\\c\nd",verdict="allow"} 1` + "\n"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("want %q in:\n%s", want, buf.String())
	}
	for _, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if line == "" {
			t.Fatal("empty line: a newline was not escaped")
		}
	}
}

func TestWriteFamiliesPanicsOnBadNames(t *testing.T) {
	for name, f := range map[string]family{
		"metric":  {name: "bad-name", typ: typeGauge},
		"counter": {name: "no_suffix", typ: typeCounter},
		"label":   {name: "ok", typ: typeGauge, series: []series{{labels: []string{"bad-label", "x"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			writeFamilies(&bytes.Buffer{}, []family{f})
		})
	}
}

func TestConcurrentObservations(t *testing.T) {
	m := NewMetrics()
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 500; j++ {
				m.Connection("api", "allow")
				m.Closed("api", 1, 1, time.Second)
				m.ConnectLatency("api", time.Millisecond)
				m.HealthCheck("api", "s", backend.CheckOK)
			}
		}()
	}
	for i := 0; i < 10; i++ {
		m.WriteText(&bytes.Buffer{}, Gauges{})
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	var buf bytes.Buffer
	m.WriteText(&buf, Gauges{})
	if !strings.Contains(buf.String(), `nfsync_proxy_connections_total{listener="api",verdict="allow"} 2000`) {
		t.Fatal(buf.String())
	}
}
