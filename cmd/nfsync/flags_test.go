package main

import (
	"flag"
	"testing"
	"time"
)

func TestAgentFlagsReachConfig(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	_, get := agentFlags(fs)
	err := fs.Parse([]string{
		"--environment", "prod", "--source-url", "/srv/x", "--interval", "2m",
		"--jitter-percent", "5", "--rollback-window", "0s", "--rollback-command", `["/bin/check","--fast"]`,
		"--allow-fail-open", "--allowlist-shrink-percent", "0", "--public-key", "k:abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := get()
	if f.Environment != "prod" || f.SourceURL != "/srv/x" {
		t.Fatalf("strings: %+v", f)
	}
	if f.TriggerInterval == nil || *f.TriggerInterval != 2*time.Minute {
		t.Fatalf("interval: %v", f.TriggerInterval)
	}
	if f.RollbackWindow == nil || *f.RollbackWindow != 0 {
		t.Fatal("explicit 0s rollback window lost")
	}
	if f.JitterPercent == nil || *f.JitterPercent != 5 || f.AllowlistShrinkPercent == nil || *f.AllowlistShrinkPercent != 0 {
		t.Fatal("int flags lost")
	}
	if f.AllowFailOpen == nil || !*f.AllowFailOpen {
		t.Fatal("bool flag without value not set")
	}
	if f.RollbackCommand != `["/bin/check","--fast"]` || len(f.PublicKeys) != 1 {
		t.Fatalf("rollback command / keys: %+v", f)
	}
	if f.ForceVersion != nil || f.SourceTimeout != nil {
		t.Fatal("unset flags must stay nil")
	}
}
