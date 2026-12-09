package reconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/haproxy"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
)

// fakeProxy behaves like haproxy.Applier: Apply is a no-op for the current
// hash, and on failure the previous config stays current.
type fakeProxy struct {
	current     string
	applied     []*haproxy.Config // successful, changing applies
	validates   int
	failValid   error
	failApply   error
	reloadCount int
}

func (p *fakeProxy) CurrentHash() string { return p.current }
func (p *fakeProxy) ConfigPath() string  { return "/etc/haproxy/nfsync/current/haproxy.cfg" }
func (p *fakeProxy) Validate(_ context.Context, c *haproxy.Config) error {
	if c.Hash == p.current {
		return nil
	}
	p.validates++
	return p.failValid
}
func (p *fakeProxy) Apply(_ context.Context, c *haproxy.Config) (haproxy.Result, error) {
	if c.Hash == p.current {
		return haproxy.Result{}, nil
	}
	if p.failApply != nil {
		p.reloadCount += 2
		return haproxy.Result{Reloads: 2, ReloadErrors: 1, Restored: true}, p.failApply
	}
	p.reloadCount++
	p.current = c.Hash
	p.applied = append(p.applied, c)
	return haproxy.Result{Changed: true, Reloads: 1}, nil
}

func (p *fakeProxy) last() *haproxy.Config {
	if len(p.applied) == 0 {
		return nil
	}
	return p.applied[len(p.applied)-1]
}

// newProxyFixture is a fixture in mode "proxy" with a fake HAProxy.
func newProxyFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.cfg.Mode = config.ModeProxy
	f.proxy = &fakeProxy{}
	f.newAgent()
	return f
}

// withProxy adds a proxy stanza: listener "web" on 443 (filtered by the
// "web" filter policy) and listener "lb" on 8443 accepting the PROXY
// protocol, filtered by HAProxy with the "office" allow list and the
// "block" deny list. server is the backend's server address.
func withProxy(server string) func(m map[string]any) {
	return func(m map[string]any) {
		m["proxy"] = map[string]any{
			"listeners": []any{
				map[string]any{"name": "web", "port": 443, "backend": "app"},
				map[string]any{"name": "lb", "port": 8443, "backend": "app", "accept_proxy": true,
					"allow": []any{"office"}, "deny": []any{"block"}},
			},
			"backends": []any{
				map[string]any{"name": "app", "servers": []any{map[string]any{"name": "s1", "address": server}}},
			},
		}
	}
}

func TestProxyModeAppliesBoth(t *testing.T) {
	f := newProxyFixture(t)
	if f.rep.Snapshot().Healthy() {
		t.Fatal("healthy before anything was applied")
	}
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	s := f.rep.Snapshot()
	if !s.Configured || s.ConfigVersion != 1 || f.app.kernel == nil {
		t.Fatalf("filter not applied: %+v", s)
	}
	c := f.proxy.last()
	if c == nil {
		t.Fatal("proxy not applied")
	}
	if !strings.Contains(string(c.Files["haproxy.cfg"]), "server s1 10.0.1.10:443") {
		t.Errorf("haproxy.cfg:\n%s", c.Files["haproxy.cfg"])
	}
	if got := string(c.Files["lists/block.acl"]); !strings.Contains(got, "192.0.2.0/24\n") {
		t.Errorf("block.acl: %q", got)
	}
	if got := string(c.Files["lists/office.acl"]); !strings.Contains(got, "198.51.100.0/24\n2001:db8::/32\n") {
		t.Errorf("office.acl: %q", got)
	}
	p := s.Proxy
	if p == nil || !p.Enabled || !p.Applied || p.ConfigVersion != 1 || p.ConfigHash != c.Hash || len(p.Listeners) != 2 ||
		p.SectionSHA256 == "" || p.SectionSHA256 != s.SectionHashes["proxy"] || p.LastReloadResult != "success" {
		t.Fatalf("proxy status: %+v", p)
	}
	if !p.Listeners[1].AcceptProxy || !p.Listeners[1].HAProxyFiltering || p.Listeners[0].HAProxyFiltering {
		t.Errorf("listeners: %+v", p.Listeners)
	}
	if !s.Healthy() {
		t.Fatal("not healthy after applying both")
	}

	// A list change only changes an ACL file: a new proxy apply.
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.9\n", "office": defaultLists["office"]}, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	if len(f.proxy.applied) != 2 || !strings.Contains(string(f.proxy.last().Files["lists/block.acl"]), "203.0.113.9/32") {
		t.Fatalf("list change not applied to the proxy (%d applies)", len(f.proxy.applied))
	}
	// The proxy stanza unchanged and lists unchanged: no proxy apply.
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.9\n", "office": defaultLists["office"]}, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	if len(f.proxy.applied) != 2 || f.rep.Snapshot().Proxy.ConfigVersion != 3 {
		t.Fatalf("identical proxy config re-applied (%d applies) or version not tracked", len(f.proxy.applied))
	}
}

func TestProxyModeRejectsManifestWithoutProxy(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, nil)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no proxy stanza") {
		t.Fatalf("got %v", err)
	}
	if f.app.applies != 0 || len(f.proxy.applied) != 0 || f.rep.Snapshot().Healthy() {
		t.Fatal("something was applied")
	}
}

func TestProxyValidateFailureChangesNothing(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	kernel, applies, persisted := f.app.kernel, f.app.applies, f.persistedVersion()

	f.proxy.failValid = errors.New("haproxy -c: [ALERT] could not resolve address 'nope.invalid'")
	// Also a filter change, which must not be applied.
	f.publish(defaultLists, func(m map[string]any) {
		withProxy("nope.invalid:443")(m)
		m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)["ports"] = map[string]any{"tcp": []any{443, 444}}
	})
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "could not resolve") {
		t.Fatalf("got %v", err)
	}
	if f.app.kernel != kernel || f.app.applies != applies || len(f.proxy.applied) != 1 || f.persistedVersion() != persisted {
		t.Fatal("a rejected manifest changed enforcement")
	}
	s := f.rep.Snapshot()
	if s.ConfigVersion != 1 || !s.Healthy() || s.Rollbacks != 0 {
		t.Fatalf("status: %+v", s)
	}
	// Validation failures are not remembered: fixing the environment (DNS)
	// lets the same manifest through on the next pass.
	f.proxy.failValid = nil
	f.mustReconcile()
	if f.rep.Snapshot().ConfigVersion != 2 || f.rep.Snapshot().Proxy.ConfigVersion != 2 || !hasPort(f.app.kernel, 444) {
		t.Fatalf("manifest not applied after the fix: %+v", f.rep.Snapshot())
	}
}

func TestProxyApplyFailureRollsBackFilter(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	before := f.app.kernel
	beforeHash := f.proxy.current

	f.proxy.failApply = errors.New("reload command \"systemctl\": exit status 1; previous config restored")
	f.publish(defaultLists, func(m map[string]any) {
		withProxy("10.0.1.11:443")(m)
		m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)["ports"] = map[string]any{"tcp": []any{443, 444}}
	})
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback") || !strings.Contains(err.Error(), "proxy: reload command") {
		t.Fatalf("got %v", err)
	}
	if sameRuleset(f.app.kernel, before) == false || hasPort(f.app.kernel, 444) {
		t.Fatal("nftables change of the failed manifest was not rolled back")
	}
	if f.proxy.current != beforeHash {
		t.Fatal("proxy config changed")
	}
	s := f.rep.Snapshot()
	if s.ConfigVersion != 1 || f.persistedVersion() != 1 || s.Rollbacks != 1 || s.LastRollback == nil || s.LastRollback.Version != 2 {
		t.Fatalf("status/persisted after rollback: %+v persisted %d", s, f.persistedVersion())
	}
	if s.Proxy.ConfigVersion != 1 || !s.Proxy.Applied || !strings.Contains(s.Proxy.LastError, "reload command") ||
		s.Proxy.LastReloadResult != "error" || !s.Healthy() {
		t.Fatalf("proxy status: %+v", s.Proxy)
	}
	// The failed manifest is not retried; a new one is.
	f.proxy.failApply = nil
	n := f.proxy.reloadCount
	f.mustReconcile()
	if f.proxy.reloadCount != n || f.rep.Snapshot().ConfigVersion != 1 {
		t.Fatal("rejected manifest retried")
	}
	f.publish(defaultLists, withProxy("10.0.1.11:443"))
	f.mustReconcile()
	if s := f.rep.Snapshot(); s.ConfigVersion != 3 || s.Proxy.ConfigVersion != 3 || s.Proxy.LastError != "" {
		t.Fatalf("new manifest: %+v %+v", s, s.Proxy)
	}
}

func hasPort(rs *ir.Ruleset, port uint16) bool {
	for _, c := range rs.Chains {
		for _, r := range c.Rules {
			for _, p := range r.Match.DPorts {
				if p.From <= port && port <= p.To {
					return true
				}
			}
		}
	}
	return false
}

func TestProxySelfCheckRollbackRestoresProxy(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	firstHash := f.proxy.current

	f.enableRollback("false", 40*time.Millisecond)
	f.publish(defaultLists, func(m map[string]any) {
		withProxy("10.0.1.11:443")(m)
		m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)["ports"] = map[string]any{"tcp": []any{443, 444}}
	})
	if err := f.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("got %v", err)
	}
	if f.proxy.current != firstHash || len(f.proxy.applied) != 3 {
		t.Fatalf("proxy not restored after the rollback (%d applies)", len(f.proxy.applied))
	}
	if p := f.rep.Snapshot().Proxy; p.ConfigVersion != 1 || p.ConfigHash != firstHash {
		t.Fatalf("proxy status: %+v", p)
	}
}

func TestProxyLastKnownGoodAtRestart(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()

	// Restart: same files on disk, so loading last-known-good is a no-op
	// for HAProxy, and the node is healthy right away.
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.proxy.applied) != 1 || !f.rep.Snapshot().Healthy() {
		t.Fatalf("restart: %d applies, status %+v", len(f.proxy.applied), f.rep.Snapshot().Proxy)
	}

	// Reboot onto a fresh host where HAProxy's files are gone and backend
	// DNS does not resolve yet: the filter still comes from last-known-good
	// (not the baseline), the node stays unhealthy, and the next pass
	// applies the proxy config.
	f.proxy.current = ""
	f.proxy.failValid = errors.New("haproxy -c: could not resolve")
	f.app.kernel = nil
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatalf("proxy problem failed last-known-good: %v", err)
	}
	s := f.rep.Snapshot()
	if !s.Configured || f.app.kernel == nil || s.Healthy() || !strings.Contains(s.Proxy.LastError, "could not resolve") {
		t.Fatalf("after LKG with failing proxy: %+v %+v", s, s.Proxy)
	}
	f.proxy.failValid = nil
	f.mustReconcile() // source unchanged; the re-enforce retries the proxy
	if s := f.rep.Snapshot(); !s.Healthy() || s.Proxy.LastError != "" || f.proxy.current == "" {
		t.Fatalf("proxy not retried: %+v", s.Proxy)
	}
}

func TestFilterModeIgnoresProxyStanza(t *testing.T) {
	f := newFixture(t)
	f.proxy = &fakeProxy{}
	f.newAgent() // mode filter, proxy applier present
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	s := f.rep.Snapshot()
	if len(f.proxy.applied) != 0 || f.proxy.validates != 0 {
		t.Fatal("filter mode applied the proxy stanza")
	}
	if s.Proxy == nil || !s.Proxy.Ignored || s.Proxy.Enabled || !s.Healthy() {
		t.Fatalf("status: %+v", s.Proxy)
	}
	f.publish(defaultLists, nil)
	f.mustReconcile()
	if f.rep.Snapshot().Proxy != nil {
		t.Fatal("proxy status kept without a proxy stanza")
	}
}
