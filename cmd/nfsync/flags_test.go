package main

import (
	"flag"
	"io"
	"strings"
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

func TestConsulFlagsReachConfig(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	_, get := agentFlags(fs)
	err := fs.Parse([]string{
		"--source-url", "consul://consul:8500/nfsync/prod/", "--trigger", "watch",
		"--source-consul-token-file", "/run/consul-token", "--source-consul-ca-file", "/etc/ca.pem",
		"--source-consul-datacenter", "dc2",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := get()
	if f.SourceConsulTokenFile != "/run/consul-token" || f.SourceConsulCAFile != "/etc/ca.pem" ||
		f.SourceConsulDatacenter != "dc2" || f.TriggerType != "watch" {
		t.Fatalf("consul flags: %+v", f)
	}
}

func TestProxyFlagsReachConfig(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	_, get := agentFlags(fs)
	err := fs.Parse([]string{
		"--mode", "proxy", "--proxy-handoff-dir", "/run/a", "--proxy-status-dir", "/run/b", "--proxy-check-timeout", "3s",
		"--proxy-max-connections", "1000", "--proxy-log-connections", "denied", "--proxy-log-rate", "50",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := get()
	if f.Mode != "proxy" || f.ProxyHandoffDir != "/run/a" || f.ProxyStatusDir != "/run/b" ||
		f.ProxyCheckTimeout == nil || *f.ProxyCheckTimeout != 3*time.Second || *f.ProxyMaxConnections != 1000 ||
		f.ProxyLogConnections != "denied" || *f.ProxyLogRate != 50 {
		t.Fatalf("proxy flags: %+v", f)
	}
}

func TestRemovedHAProxyFlags(t *testing.T) {
	for _, name := range []string{"proxy-haproxy-bin", "proxy-config-dir", "proxy-reload-command"} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		agentFlags(fs)
		err := fs.Parse([]string{"--" + name, "x"})
		if err == nil || !strings.Contains(err.Error(), "HAProxy is no longer used") {
			t.Errorf("--%s: %v", name, err)
		}
	}
}
