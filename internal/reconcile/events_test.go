package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/ir"
)

// jsonLog points the agent's logger at a buffer and returns a function
// listing the decoded lines with the given event.
func (f *fixture) jsonLog() func(event string) []map[string]any {
	var buf bytes.Buffer
	f.agent.d.Log = slog.New(slog.NewJSONHandler(&buf, nil))
	return func(event string) []map[string]any {
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event {
				out = append(out, m)
			}
		}
		return out
	}
}

func TestEventsConfigAppliedAndPolicyState(t *testing.T) {
	f := newFixture(t)
	events := f.jsonLog()
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if ev := events("config_applied"); len(ev) != 1 || ev[0]["version"] != float64(1) {
		t.Fatalf("config_applied events %v", ev)
	}
	if ev := events("policy_state"); len(ev) != 0 {
		t.Fatalf("policy_state while enforcing: %v", ev)
	}
	// Source gone past max_staleness: one transition, not one per pass.
	os.Remove(filepath.Join(f.srcDir, "config.json"))
	f.now = f.now.Add(2 * time.Hour)
	for range 3 {
		_ = f.agent.Reconcile(context.Background())
	}
	ev := events("policy_state")
	if len(ev) != 1 || ev[0]["policy"] != "web" || ev[0]["from"] != "enforcing" || ev[0]["to"] != "failed_closed" || ev[0]["level"] != "WARN" {
		t.Fatalf("policy_state events %v", ev)
	}
	if ev := events("reconcile_failed"); len(ev) != 3 {
		t.Fatalf("reconcile_failed events: %d", len(ev))
	}
	// Source back: transition back to enforcing.
	f.publish(defaultLists, nil)
	f.mustReconcile()
	ev = events("policy_state")
	if len(ev) != 2 || ev[1]["to"] != "enforcing" {
		t.Fatalf("policy_state events after recovery %v", ev)
	}
}

func TestDropLogRendered(t *testing.T) {
	f := newFixture(t)
	f.cfg.Log.Drops.Enabled = true
	f.publish(defaultLists, nil)
	f.mustReconcile()
	var logs, drops int
	for _, c := range f.app.kernel.Chains {
		for _, r := range c.Rules {
			if r.Log != nil {
				logs++
				if r.Log.Group != 2710 || r.Log.Rate != 5 || r.Log.Burst != 10 || !strings.HasPrefix(r.Log.Prefix, "nfsync policy:") {
					t.Errorf("log rule %+v", r.Log)
				}
			}
			if r.Verdict == ir.Drop && r.Comment != "default_inbound:drop" {
				drops++
			}
		}
	}
	if logs == 0 || logs != drops {
		t.Fatalf("%d log rules for %d policy drop rules (default_inbound not logged by default)", logs, drops)
	}
}
