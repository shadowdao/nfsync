package reconcile

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/proxyhandoff"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/ir"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// fakeProxy behaves like proxyhandoff.Applier plus a proxy process:
// config.json is written only when its bytes change (a restore that only
// adds no_revoke counts as unchanged on the next apply), and the "proxy"
// processes each written file at once: it rejects it (reject set, never a
// restore) or applies it, unless it is not running.
type fakeProxy struct {
	file      []byte            // config.json (nil = none)
	written   []*handoff.Config // every config.json written
	validates int               // Validate calls
	failValid error             // Validate fails
	reject    error             // the proxy rejects new (non-restore) configs
	stopped   bool              // the proxy is not running
	applied   string            // hash the proxy serves
	rejected  string            // hash the proxy last rejected
	removed   int               // Remove calls
	fresh     []time.Time       // WriteFreshness references
}

func (p *fakeProxy) HandoffPath() string { return "/run/nfsync/proxy/config.json" }

func (p *fakeProxy) Validate(c *handoff.Config) error {
	p.validates++
	if _, err := handoff.Encode(c); err != nil {
		return err
	}
	return p.failValid
}

func (p *fakeProxy) Apply(_ context.Context, c *handoff.Config) (proxyhandoff.Result, error) {
	b, err := handoff.Encode(c)
	if err != nil {
		return proxyhandoff.Result{}, err
	}
	res := proxyhandoff.Result{Hash: handoff.Hash(b)}
	alt := c
	if !c.NoRevoke {
		n := *c
		n.NoRevoke = true
		alt = &n
	}
	ab, _ := handoff.Encode(alt)
	switch {
	case string(p.file) == string(b):
	case string(p.file) == string(ab):
		res.Hash = handoff.Hash(ab)
	default:
		p.file = b
		p.written = append(p.written, c)
		res.Written = true
	}
	if p.stopped {
		res.NotRunning = "proxy not running (no status.json)"
		return res, nil
	}
	p.process()
	switch handoff.Hash(p.file) {
	case p.applied:
		res.Acknowledged = true
		return res, nil
	case p.rejected:
		return res, fmt.Errorf("proxy rejected config %s: %w", res.Hash[:12], p.reject)
	}
	return res, errors.New("proxy did not acknowledge config within check_timeout")
}

// process is the proxy picking up config.json (at start or on change).
func (p *fakeProxy) process() {
	if p.file == nil {
		return
	}
	h := handoff.Hash(p.file)
	if h == p.applied || h == p.rejected {
		return
	}
	c, err := handoff.Decode(p.file)
	if err != nil {
		panic(err)
	}
	if p.reject != nil && !c.NoRevoke {
		p.rejected = h
		return
	}
	p.applied = h
}

func (p *fakeProxy) Remove() error {
	p.removed++
	p.file = nil
	return nil
}

func (p *fakeProxy) WriteFreshness(ref time.Time) error {
	p.fresh = append(p.fresh, ref)
	return nil
}

func (p *fakeProxy) Process() proxyhandoff.Process {
	if p.stopped {
		return proxyhandoff.Process{Reason: "proxy not running (no status.json)"}
	}
	return proxyhandoff.Process{Running: true, PID: 7, Version: "test", HeartbeatAt: time.Unix(1, 0)}
}

// last returns the last written config.
func (p *fakeProxy) last() *handoff.Config {
	if len(p.written) == 0 {
		return nil
	}
	return p.written[len(p.written)-1]
}

// newProxyFixture is a fixture in mode "proxy" with a fake proxy.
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
// protocol, filtered by the proxy with the "office" allow list and the
// "block" deny list. server is the backend's server address.
func withProxy(server string) func(m map[string]any) {
	return func(m map[string]any) {
		m["proxy"] = map[string]any{
			"listeners": []any{
				map[string]any{"name": "web", "port": 443, "backend": "app"},
				map[string]any{"name": "lb", "port": 8443, "backend": "app", "accept_proxy": true,
					"allow": []any{"office"}, "deny": []any{"block"}, "max_staleness": "2h",
					"revocation": map[string]any{"max_kills": 7}},
			},
			"backends": []any{
				map[string]any{"name": "app", "servers": []any{map[string]any{"name": "s1", "address": server}}},
			},
		}
	}
}

// withStructural also changes the web policy's ports (a structural
// nftables change).
func withStructural(server string) func(m map[string]any) {
	return func(m map[string]any) {
		withProxy(server)(m)
		m["filter"].(map[string]any)["policies"].([]any)[0].(map[string]any)["ports"] = map[string]any{"tcp": []any{443, 444}}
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
		t.Fatal("proxy config not handed over")
	}
	if c.ManifestVersion != 1 || c.ManifestSHA256 != s.ManifestSHA256 || c.NoRevoke {
		t.Errorf("config header: %d %s %v", c.ManifestVersion, c.ManifestSHA256, c.NoRevoke)
	}
	if b := c.Proxy.Backends[0]; b.Servers[0].Address != "10.0.1.10:443" || b.Balance != config.BalanceRoundRobin ||
		!b.HealthCheck.Enabled || b.HealthCheck.Fall != 3 {
		t.Errorf("backend: %+v", b)
	}
	if l := c.Proxy.Listeners[1]; l.Address != "0.0.0.0" || !l.AcceptProxy || l.MaxStaleness.D() != 2*time.Hour ||
		l.OnFailure != config.FailClosed || !l.DropEstablished || l.MaxKills != 7 {
		t.Errorf("listener: %+v", l)
	}
	if c.Proxy.Timeouts.ProxyHeader.D() != 3*time.Second || c.Proxy.ResolveInterval.D() != 30*time.Second {
		t.Errorf("defaults: %+v %v", c.Proxy.Timeouts, c.Proxy.ResolveInterval)
	}
	if got := c.Lists["block"].Entries; len(got) != 1 || got[0].Prefix.String() != "192.0.2.0/24" {
		t.Errorf("block: %+v", got)
	}
	if got := c.Lists["office"].Entries; len(got) != 2 || got[1].Prefix.String() != "2001:db8::/32" {
		t.Errorf("office: %+v", got)
	}
	if !c.Local.Revocation || c.Local.LogConnections != "all" || c.Local.LogRate != 1000 || c.Local.AllowFailOpen {
		t.Errorf("local: %+v", c.Local)
	}
	p := s.Proxy
	if p == nil || !p.Enabled || !p.Applied || p.ConfigVersion != 1 || p.ConfigHash != f.proxy.applied || len(p.Listeners) != 2 ||
		p.SectionSHA256 == "" || p.SectionSHA256 != s.SectionHashes["proxy"] || p.LastHandoffResult != "applied" ||
		p.HandoffPath != "/run/nfsync/proxy/config.json" {
		t.Fatalf("proxy status: %+v", p)
	}
	if !p.Listeners[1].AcceptProxy || !p.Listeners[1].ProxyFiltering || p.Listeners[0].ProxyFiltering {
		t.Errorf("listeners: %+v", p.Listeners)
	}
	if p.Process == nil || !p.Process.Running || p.Process.PID != 7 {
		t.Errorf("process: %+v", p.Process)
	}
	if !s.Healthy() {
		t.Fatal("not healthy after applying both")
	}

	// A list change is a new handoff.
	f.publish(map[string]string{"block": "192.0.2.0/24\n203.0.113.9\n", "office": defaultLists["office"]}, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	if len(f.proxy.written) != 2 || len(f.proxy.last().Lists["block"].Entries) != 2 {
		t.Fatalf("list change not handed over (%d writes)", len(f.proxy.written))
	}
	// Re-enforcing the unchanged config does not write it again.
	f.mustReconcile()
	if len(f.proxy.written) != 2 {
		t.Fatalf("unchanged config rewritten (%d writes)", len(f.proxy.written))
	}
	f.wantMetrics(map[string]string{`nfsync_proxy_handoff_total{result="applied"}`: "2"})
}

func TestProxyModeRejectsManifestWithoutProxy(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, nil)
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no proxy stanza") {
		t.Fatalf("got %v", err)
	}
	if f.app.applies != 0 || len(f.proxy.written) != 0 || f.rep.Snapshot().Healthy() {
		t.Fatal("something was applied")
	}
}

func TestProxyValidateFailureChangesNothing(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	kernel, applies, persisted := f.app.kernel, f.app.applies, f.persistedVersion()

	f.proxy.failValid = errors.New("proxy.handoff_dir /run/nfsync/proxy does not exist")
	// Also a filter change, which must not be applied.
	f.publish(defaultLists, withStructural("10.0.1.11:443"))
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("got %v", err)
	}
	if f.app.kernel != kernel || f.app.applies != applies || len(f.proxy.written) != 1 || f.persistedVersion() != persisted {
		t.Fatal("a rejected manifest changed enforcement")
	}
	s := f.rep.Snapshot()
	if s.ConfigVersion != 1 || !s.Healthy() || s.Rollbacks != 0 {
		t.Fatalf("status: %+v", s)
	}
	// Validation failures are not remembered: fixing the environment lets
	// the same manifest through on the next pass.
	f.proxy.failValid = nil
	f.mustReconcile()
	if f.rep.Snapshot().ConfigVersion != 2 || f.rep.Snapshot().Proxy.ConfigVersion != 2 || !hasPort(f.app.kernel, 444) {
		t.Fatalf("manifest not applied after the fix: %+v", f.rep.Snapshot())
	}
}

func TestProxyInvalidStanzaRejectedBeforeApply(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	applies := f.app.applies
	// An unresolvable DNS name is not a validation error any more: the
	// proxy resolves names itself.
	f.publish(defaultLists, withStructural("does-not-resolve.invalid:443"))
	f.mustReconcile()
	if f.app.applies == applies || f.proxy.last().Proxy.Backends[0].Servers[0].Address != "does-not-resolve.invalid:443" {
		t.Fatal("manifest with a DNS-named server not applied")
	}
}

func TestProxyRejectionRollsBackFilter(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	before := f.app.kernel
	firstHash := f.proxy.applied

	f.proxy.reject = errors.New(`listener "lb" (0.0.0.0 port 8443) is not bound: address already in use`)
	f.publish(defaultLists, withStructural("10.0.1.11:443"))
	err := f.agent.Reconcile(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rollback") || !strings.Contains(err.Error(), "proxy: proxy rejected config") {
		t.Fatalf("got %v", err)
	}
	if !sameRuleset(f.app.kernel, before) || hasPort(f.app.kernel, 444) {
		t.Fatal("nftables change of the rejected manifest was not rolled back")
	}
	// The previous config.json was written back, with no_revoke.
	restored := f.proxy.last()
	if len(f.proxy.written) != 3 || !restored.NoRevoke || restored.ManifestVersion != 1 {
		t.Fatalf("previous proxy config not restored: %d writes, last %+v", len(f.proxy.written), restored)
	}
	if f.proxy.applied == firstHash || f.proxy.applied != handoff.Hash(f.proxy.file) {
		t.Fatal("the proxy does not serve the restored config")
	}
	s := f.rep.Snapshot()
	if s.ConfigVersion != 1 || f.persistedVersion() != 1 || s.Rollbacks != 1 || s.LastRollback == nil || s.LastRollback.Version != 2 {
		t.Fatalf("status/persisted after rollback: %+v persisted %d", s, f.persistedVersion())
	}
	if s.Proxy.ConfigVersion != 1 || !s.Proxy.Applied || !strings.Contains(s.Proxy.LastError, "address already in use") ||
		s.Proxy.LastHandoffResult != "applied" || !s.Healthy() {
		t.Fatalf("proxy status: %+v", s.Proxy)
	}
	f.wantMetrics(map[string]string{`nfsync_proxy_handoff_total{result="rejected"}`: "1"})

	// The rejected manifest is not retried, and re-enforcing the restored
	// config does not rewrite it.
	f.proxy.reject = nil
	n := len(f.proxy.written)
	f.mustReconcile()
	if len(f.proxy.written) != n || f.rep.Snapshot().ConfigVersion != 1 {
		t.Fatal("rejected manifest retried or restored config rewritten")
	}
	if !strings.Contains(f.rep.Snapshot().Proxy.LastError, "address already in use") {
		t.Fatal("the rejection was cleared by re-enforcing the restored config")
	}
	f.publish(defaultLists, withProxy("10.0.1.11:443"))
	f.mustReconcile()
	if s := f.rep.Snapshot(); s.ConfigVersion != 3 || s.Proxy.ConfigVersion != 3 || s.Proxy.LastError != "" || f.proxy.last().NoRevoke {
		t.Fatalf("new manifest: %+v %+v", s, s.Proxy)
	}
}

func TestProxyRejectionOfFirstConfigRemovesHandoff(t *testing.T) {
	f := newProxyFixture(t)
	if err := f.agent.ApplyBaseline(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.proxy.reject = errors.New("bind: permission denied")
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	if err := f.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("got %v", err)
	}
	if f.proxy.removed != 1 || f.proxy.file != nil {
		t.Fatal("config.json of the rolled-back first config not removed")
	}
	if s := f.rep.Snapshot(); s.Configured || s.Healthy() {
		t.Fatalf("status: %+v", s)
	}
}

func TestProxyNotRunningNoRollback(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()

	f.proxy.stopped = true
	f.publish(defaultLists, withStructural("10.0.1.11:443"))
	f.mustReconcile()
	s := f.rep.Snapshot()
	if s.ConfigVersion != 2 || f.persistedVersion() != 2 || s.Rollbacks != 0 || !hasPort(f.app.kernel, 444) {
		t.Fatalf("manifest rolled back because the proxy is not running: %+v", s)
	}
	if p := s.Proxy; p.Applied || p.ConfigVersion != 2 || p.LastHandoffResult != "not_running" ||
		p.Process == nil || p.Process.Running || !strings.Contains(p.Process.Reason, "not running") {
		t.Fatalf("proxy status: %+v %+v", p, p.Process)
	}
	if s.Healthy() {
		t.Fatal("healthy while the proxy has not acknowledged the config")
	}
	if f.proxy.last().ManifestVersion != 2 {
		t.Fatal("config.json not left in place for the proxy")
	}
	f.wantMetrics(map[string]string{`nfsync_proxy_handoff_total{result="not_running"}`: "1"})

	// The proxy starts and picks the file up; the next pass sees the
	// acknowledgement without writing anything.
	f.proxy.stopped = false
	n := len(f.proxy.written)
	f.mustReconcile()
	if s := f.rep.Snapshot(); !s.Healthy() || !s.Proxy.Applied || len(f.proxy.written) != n {
		t.Fatalf("after the proxy started: %+v (%d writes)", s.Proxy, len(f.proxy.written))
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
	first := f.proxy.last()

	f.enableRollback("false", 40*time.Millisecond)
	f.publish(defaultLists, withStructural("10.0.1.11:443"))
	if err := f.agent.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("got %v", err)
	}
	restored := f.proxy.last()
	if len(f.proxy.written) != 3 || !restored.NoRevoke || restored.ManifestVersion != first.ManifestVersion ||
		restored.ManifestSHA256 != first.ManifestSHA256 {
		t.Fatalf("proxy not restored after the rollback (%d writes): %+v", len(f.proxy.written), restored)
	}
	if p := f.rep.Snapshot().Proxy; p.ConfigVersion != 1 || p.ConfigHash != f.proxy.applied || !p.Applied {
		t.Fatalf("proxy status: %+v", p)
	}
}

func TestProxyLastKnownGoodAtRestart(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()

	// Restart: the same config.json is in /run, so loading last-known-good
	// writes nothing and the node is healthy right away.
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.proxy.written) != 1 || !f.rep.Snapshot().Healthy() {
		t.Fatalf("restart: %d writes, status %+v", len(f.proxy.written), f.rep.Snapshot().Proxy)
	}

	// Reboot: /run is empty and the handoff directory is not usable yet.
	// The filter still comes from last-known-good (not the baseline), the
	// node stays unhealthy, and the next pass hands the config over.
	*f.proxy = fakeProxy{failValid: errors.New("proxy.handoff_dir /run/nfsync/proxy does not exist")}
	f.app.kernel = nil
	f.newAgent()
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatalf("proxy problem failed last-known-good: %v", err)
	}
	s := f.rep.Snapshot()
	if !s.Configured || f.app.kernel == nil || s.Healthy() || !strings.Contains(s.Proxy.LastError, "does not exist") {
		t.Fatalf("after LKG with failing proxy: %+v %+v", s, s.Proxy)
	}
	f.proxy.failValid = nil
	f.mustReconcile() // source unchanged; the re-enforce retries the proxy
	if s := f.rep.Snapshot(); !s.Healthy() || s.Proxy.LastError != "" || f.proxy.file == nil {
		t.Fatalf("proxy not retried: %+v", s.Proxy)
	}
}

func TestProxyFreshnessEveryPass(t *testing.T) {
	f := newProxyFixture(t)
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	if len(f.proxy.fresh) != 1 || !f.proxy.fresh[0].Equal(f.now) {
		t.Fatalf("freshness after the first pass: %v", f.proxy.fresh)
	}
	contact := f.now
	// The source becomes unreachable: freshness keeps being written with
	// the last contact.
	f.now = f.now.Add(10 * time.Minute)
	f.agent.d.Source = failingSource{}
	_ = f.agent.Reconcile(context.Background())
	if len(f.proxy.fresh) != 2 || !f.proxy.fresh[1].Equal(contact) {
		t.Fatalf("freshness while the source is down: %v", f.proxy.fresh)
	}

	// Restart from last-known-good without contact: the reference is the
	// manifest's expiry (D23(a)): not stale until it passes.
	f.newAgent()
	f.agent.d.Source = failingSource{}
	if err := f.agent.LoadLastKnownGood(context.Background()); err != nil {
		t.Fatal(err)
	}
	expires := f.now.Add(-10 * time.Minute).Add(7 * 24 * time.Hour)
	if got := f.proxy.fresh[len(f.proxy.fresh)-1]; !got.Equal(expires) {
		t.Fatalf("freshness without contact = %v, want the manifest expiry %v", got, expires)
	}
}

func TestProxyLocalSettings(t *testing.T) {
	f := newProxyFixture(t)
	f.cfg.AllowFailOpen = true
	f.cfg.Revocation.Methods = []string{config.RevokeRules, config.RevokeConntrack}
	f.cfg.Proxy.LogConnections = config.ProxyLogDenied
	f.cfg.Proxy.MaxConnections = new(500)
	f.newAgent()
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	l := f.proxy.last().Local
	if !l.AllowFailOpen || l.Revocation || l.LogConnections != "denied" || l.MaxConnections != 500 {
		t.Fatalf("local: %+v", l)
	}
}

func TestFilterModeIgnoresProxyStanza(t *testing.T) {
	f := newFixture(t)
	f.proxy = &fakeProxy{}
	f.newAgent() // mode filter, proxy applier present
	f.publish(defaultLists, withProxy("10.0.1.10:443"))
	f.mustReconcile()
	s := f.rep.Snapshot()
	if len(f.proxy.written) != 0 || f.proxy.validates != 0 || len(f.proxy.fresh) != 0 {
		t.Fatal("filter mode handed the proxy stanza over")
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

// failingSource is an unreachable config source.
type failingSource struct{}

func (failingSource) Fetch(context.Context, string, string) ([]byte, string, bool, error) {
	return nil, "", false, errors.New("source unreachable")
}
