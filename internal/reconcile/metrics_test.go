package reconcile

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// metric returns the value of the series written exactly as series (name
// plus label set) in the reporter's /metrics output, failing if absent.
func (f *fixture) metric(series string) string {
	f.t.Helper()
	var buf bytes.Buffer
	if err := f.rep.WriteMetrics(&buf); err != nil {
		f.t.Fatal(err)
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			return v
		}
	}
	f.t.Fatalf("series %s not in metrics:\n%s", series, buf.String())
	return ""
}

func (f *fixture) wantMetrics(want map[string]string) {
	f.t.Helper()
	for series, v := range want {
		if got := f.metric(series); got != v {
			f.t.Errorf("%s = %s, want %s", series, got, v)
		}
	}
}

func TestMetricsFromReconcileEvents(t *testing.T) {
	f := newFixture(t)
	rev, _ := f.withRevoker()
	ctx := context.Background()

	// A new manifest: one success, one full apply.
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.wantMetrics(map[string]string{
		"nfsync_configured":                                   "1",
		"nfsync_config_version":                               "1",
		`nfsync_reconcile_total{result="success"}`:            "1",
		`nfsync_reconcile_total{result="unchanged"}`:          "0",
		`nfsync_apply_total{mode="full"}`:                     "1",
		`nfsync_enforcement{mode="closed"}`:                   "1",
		`nfsync_policy_state{policy="web",state="enforcing"}`: "1",
		`nfsync_list_prefixes{list="office",family="ipv6"}`:   "1",
		`nfsync_list_prefixes{list="block",family="ipv4"}`:    "1",
		"nfsync_config_applied_timestamp_seconds":             "1.7967312e+09",
	})

	// Nothing new: unchanged, no apply.
	f.mustReconcile()
	f.wantMetrics(map[string]string{
		`nfsync_reconcile_total{result="unchanged"}`: "1",
		`nfsync_apply_total{mode="full"}`:            "1",
	})

	// A bad signature: error, enforcement unchanged.
	f.publish(blockLists("203.0.113.0/24\n"), nil)
	f.writeFile("config.json.sig", []byte(`{"key_id":"k1","sig":"AAAA"}`))
	if err := f.agent.Reconcile(ctx); err == nil {
		t.Fatal("bad signature accepted")
	}
	f.wantMetrics(map[string]string{
		`nfsync_reconcile_total{result="error"}`: "1",
		`nfsync_apply_total{mode="full"}`:        "1",
		"nfsync_config_version":                  "1",
	})
	if f.metric("nfsync_last_error_timestamp_seconds") == "" {
		t.Fatal("no last error timestamp")
	}

	// A list change that blocks more: applied and revoked.
	f.now = f.now.Add(time.Minute)
	f.publish(blockLists("203.0.113.0/24\n"), nil)
	f.mustReconcile()
	if len(rev.calls) != 1 {
		t.Fatalf("revocation runs = %d", len(rev.calls))
	}
	f.wantMetrics(map[string]string{
		`nfsync_reconcile_total{result="success"}`: "2",
		`nfsync_apply_total{mode="full"}`:          "2",
		"nfsync_config_version":                    "3",
		"nfsync_revoked_flows_total":               "3",
		"nfsync_revoked_sockets_total":             "2",
		"nfsync_revocation_runs_total":             "1",
	})

	// Drift: counted, and the re-apply is an apply.
	f.app.kernel = nil
	if drift, err := f.agent.CheckDrift(ctx); err != nil || !drift {
		t.Fatalf("drift: %v %v", drift, err)
	}
	f.wantMetrics(map[string]string{
		"nfsync_drift_events_total":       "1",
		`nfsync_apply_total{mode="full"}`: "3",
	})

	// A structural change whose self-check fails: rolled back (apply +
	// revert), an error pass, the previous version still reported.
	f.enableRollback("false", 30*time.Millisecond)
	f.publishStructural(444)
	if err := f.agent.Reconcile(ctx); err == nil {
		t.Fatal("rollback expected")
	}
	f.wantMetrics(map[string]string{
		"nfsync_rollbacks_total":                 "1",
		`nfsync_reconcile_total{result="error"}`: "2",
		`nfsync_apply_total{mode="full"}`:        "5",
		"nfsync_config_version":                  "3",
		"nfsync_revocation_runs_total":           "1",
	})
}

// Element-aware appliers report their path; it becomes the mode label.
type modeApplier struct {
	fakeApplier
	mode string
}

func (m *modeApplier) LastApplyMode() string { return m.mode }

func TestMetricsApplyMode(t *testing.T) {
	f := newFixture(t)
	app := &modeApplier{mode: "elements"}
	f.agent.d.Applier = app
	f.publish(defaultLists, nil)
	f.mustReconcile()
	f.wantMetrics(map[string]string{
		`nfsync_apply_total{mode="elements"}`: "1",
		`nfsync_apply_total{mode="full"}`:     "0",
	})
}
