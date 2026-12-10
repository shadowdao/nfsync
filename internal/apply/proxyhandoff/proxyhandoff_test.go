package proxyhandoff

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func dur(d time.Duration) *config.Duration { return &config.Duration{Duration: d} }

func testManifest() *config.Manifest {
	return &config.Manifest{
		Version: 42,
		Proxy: &config.Proxy{
			Listeners: []config.Listener{
				{Name: "web", Port: 443, Backend: "app"},
				{Name: "lb", Port: 8443, Address: "::ffff:10.0.0.5", Backend: "app", AcceptProxy: true,
					Allow: []string{"office"}, Deny: []string{"block"}, MaxConnections: 50,
					MaxStaleness: dur(time.Hour), OnFailure: config.FailClosedNew,
					Revocation: &config.Revocation{DropEstablished: new(false), MaxKills: 9}},
			},
			Backends: []config.Backend{{Name: "app", Balance: config.BalanceSource, SendProxyV2: true,
				HealthCheck: &config.HealthCheck{Enabled: new(false), Interval: dur(5 * time.Second), Rise: 4},
				Servers: []config.Server{
					{Name: "s1", Address: "[::ffff:10.0.1.1]:443"},
					{Name: "s2", Address: "app-2.internal.example:443"},
					{Name: "s3", Address: "[2001:db8::10]:443"},
				}}},
			Timeouts:        &config.ProxyTimeouts{Client: dur(time.Minute), ProxyHeader: dur(time.Second)},
			ResolveInterval: dur(5 * time.Second),
		},
	}
}

func testLists(t *testing.T) map[string]lists.List {
	t.Helper()
	parse := func(name, body string) lists.List {
		l, _, err := lists.Parse(name, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	return map[string]lists.List{
		"block":  parse("block", "192.0.2.0/24\n203.0.113.7 # expires=2026-01-01T00:00:00Z\n"),
		"office": parse("office", "2001:db8::/32\n198.51.100.0/24\n"),
		"unused": parse("unused", "10.0.0.0/8\n"),
	}
}

func testLocal() handoff.Local {
	return handoff.Local{Revocation: true, LogConnections: handoff.LogAll, LogRate: 1000}
}

func compile(t *testing.T) *handoff.Config {
	t.Helper()
	c, err := Compile(Input{Manifest: testManifest(), ManifestSHA256: sha, Lists: testLists(t), Local: testLocal()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handoff.Encode(c); err != nil {
		t.Fatalf("compiled config does not validate: %v", err)
	}
	return c
}

func TestCompile(t *testing.T) {
	c := compile(t)
	if c.Format != handoff.Format || c.ManifestVersion != 42 || c.ManifestSHA256 != sha || c.NoRevoke {
		t.Errorf("header: %+v", c)
	}
	p := c.Proxy
	if p.Timeouts.Connect.D() != 5*time.Second || p.Timeouts.Client.D() != time.Minute ||
		p.Timeouts.Server.D() != 10*time.Minute || p.Timeouts.ProxyHeader.D() != time.Second || p.ResolveInterval.D() != 5*time.Second {
		t.Errorf("timeouts: %+v %v", p.Timeouts, p.ResolveInterval)
	}
	b := p.Backends[0]
	if b.Balance != config.BalanceSource || !b.SendProxyV2 || b.HealthCheck.Enabled || b.HealthCheck.Interval.D() != 5*time.Second ||
		b.HealthCheck.Fall != 3 || b.HealthCheck.Rise != 4 {
		t.Errorf("backend: %+v", b)
	}
	var addrs []string
	for _, s := range b.Servers {
		addrs = append(addrs, s.Address)
	}
	if got := strings.Join(addrs, " "); got != "10.0.1.1:443 app-2.internal.example:443 [2001:db8::10]:443" {
		t.Errorf("servers: %s", got)
	}
	web, lb := p.Listeners[0], p.Listeners[1]
	if web.Address != "0.0.0.0" || web.Filtered() || web.OnFailure != config.FailClosed || !web.DropEstablished ||
		web.MaxKills != config.DefaultMaxKills || web.MaxStaleness != 0 {
		t.Errorf("web: %+v", web)
	}
	if lb.Address != "10.0.0.5" || !lb.AcceptProxy || lb.MaxConnections != 50 || lb.MaxStaleness.D() != time.Hour ||
		lb.OnFailure != config.FailClosedNew || lb.DropEstablished || lb.MaxKills != 9 {
		t.Errorf("lb: %+v", lb)
	}
	if len(c.Lists) != 2 {
		t.Fatalf("lists: only the referenced ones expected, got %d", len(c.Lists))
	}
	bl := c.Lists["block"].Entries
	if len(bl) != 2 || bl[1].Prefix != netip.MustParsePrefix("203.0.113.7/32") || bl[1].Expires == nil ||
		!bl[1].Expires.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || bl[0].Expires != nil {
		t.Errorf("block (expired entries are passed on with their expiry): %+v", bl)
	}

	// Deterministic: the same input gives the same bytes.
	b1, _ := handoff.Encode(c)
	b2, _ := handoff.Encode(compile(t))
	if string(b1) != string(b2) {
		t.Error("compile is not deterministic")
	}
}

func TestCompileErrors(t *testing.T) {
	m := testManifest()
	ls := testLists(t)
	delete(ls, "office")
	if _, err := Compile(Input{Manifest: m, ManifestSHA256: sha, Lists: ls, Local: testLocal()}); err == nil ||
		!strings.Contains(err.Error(), `proxy.listeners[1].allow[0]: list "office" is not loaded`) {
		t.Errorf("missing list: %v", err)
	}
	m.Proxy = nil
	if _, err := Compile(Input{Manifest: m}); err == nil {
		t.Error("no stanza accepted")
	}
}

func TestLocalFrom(t *testing.T) {
	c := &config.AgentConfig{}
	config.ApplyAgentDefaults(c)
	if l := LocalFrom(c); !l.Revocation || l.AllowFailOpen || l.LogConnections != "all" || l.LogRate != 1000 || l.MaxConnections != 0 {
		t.Errorf("defaults: %+v", l)
	}
	c.AllowFailOpen = true
	c.Proxy.MaxConnections, c.Proxy.LogRate, c.Proxy.LogConnections = new(10), new(5), config.ProxyLogNone
	c.Revocation.Methods = []string{config.RevokeRules}
	if l := LocalFrom(c); l.Revocation || !l.AllowFailOpen || l.LogConnections != "none" || l.LogRate != 5 || l.MaxConnections != 10 {
		t.Errorf("set: %+v", l)
	}
	c.Revocation.Methods = []string{config.RevokeProxy}
	c.Revocation.Enabled = new(false)
	if LocalFrom(c).Revocation {
		t.Error("revocation.enabled false does not forbid proxy revocation")
	}
}

// env is an Applier on temporary directories with a fake clock. The proxy
// is simulated by writing status.json; onSleep runs on every poll.
type env struct {
	t       *testing.T
	a       *Applier
	handoff string
	status  string
	now     time.Time
	sleeps  int
	onSleep func(n int)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, handoff: filepath.Join(root, "handoff"), status: filepath.Join(root, "status"),
		now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	for _, d := range []string{e.handoff, e.status} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(Options{HandoffDir: e.handoff, StatusDir: e.status, CheckTimeout: 2 * time.Second,
		Now: func() time.Time { return e.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			e.sleeps++
			e.now = e.now.Add(d)
			if e.onSleep != nil {
				e.onSleep(e.sleeps)
			}
			return ctx.Err()
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	return e
}

// writeStatus writes the proxy's status.json with a fresh heartbeat.
func (e *env) writeStatus(hash, result, errMsg string, listeners ...handoff.ListenerStatus) {
	e.t.Helper()
	b, err := handoff.EncodeStatus(handoff.Status{PID: 99, Version: "v0.3.0", StartedAt: e.now.Add(-time.Hour),
		HeartbeatAt: e.now, ConfigHash: hash, Result: result, Error: errMsg, Listeners: listeners})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.status, handoff.StatusFile), b, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func bound(names ...string) []handoff.ListenerStatus {
	var out []handoff.ListenerStatus
	for _, n := range names {
		out = append(out, handoff.ListenerStatus{Name: n, Bound: true})
	}
	return out
}

func hashOf(t *testing.T, c *handoff.Config) string {
	t.Helper()
	b, err := handoff.Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	return handoff.Hash(b)
}

func TestApplyAcknowledged(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	h := hashOf(t, c)
	// The proxy picks the file up after two polls.
	e.writeStatus("", "", "")
	e.onSleep = func(n int) {
		if n == 2 {
			e.writeStatus(h, handoff.ResultApplied, "", bound("web", "lb")...)
		}
	}
	res, err := e.a.Apply(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Written || !res.Acknowledged || res.Hash != h || res.NotRunning != "" || res.Status == nil || res.Status.PID != 99 {
		t.Fatalf("result: %+v", res)
	}
	fi, err := os.Stat(e.a.HandoffPath())
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("config.json: %v %v", fi, err)
	}
	b, _ := os.ReadFile(e.a.HandoffPath())
	if handoff.Hash(b) != h {
		t.Fatal("config.json content")
	}
	if _, err := handoff.Decode(b); err != nil {
		t.Fatalf("the proxy could not decode config.json: %v", err)
	}

	// Unchanged: no write, the acknowledgement is seen at once.
	e.sleeps = 0
	res, err = e.a.Apply(context.Background(), c)
	if err != nil || res.Written || !res.Acknowledged || e.sleeps != 0 {
		t.Fatalf("unchanged apply: %+v %v (%d sleeps)", res, err, e.sleeps)
	}
}

func TestApplyRestoreAndNoRevoke(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	r := *c
	r.NoRevoke = true
	rh := hashOf(t, &r)
	e.writeStatus(rh, handoff.ResultApplied, "", bound("web", "lb")...)
	res, err := e.a.Apply(context.Background(), &r)
	if err != nil || !res.Written || !res.Acknowledged {
		t.Fatalf("restore: %+v %v", res, err)
	}
	b, _ := os.ReadFile(e.a.HandoffPath())
	if !strings.Contains(string(b), `"no_revoke":true`) {
		t.Fatalf("restore lacks no_revoke: %s", b)
	}
	// Re-enforcing the same config without no_revoke keeps the restored
	// file: nothing to hand over, and its hash is the acknowledged one.
	res, err = e.a.Apply(context.Background(), c)
	if err != nil || res.Written || !res.Acknowledged || res.Hash != rh {
		t.Fatalf("re-enforce after restore: %+v %v", res, err)
	}
}

func TestApplyRejected(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	h := hashOf(t, c)
	e.writeStatus(h, handoff.ResultRejected, "proxy.listeners[1]: bind 10.0.0.5:8443: address already in use")
	res, err := e.a.Apply(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "proxy rejected config "+h[:12]) || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("got %v", err)
	}
	if !res.Written || res.Acknowledged {
		t.Fatalf("result: %+v", res)
	}
	// The file stays for the caller to restore.
	if _, err := os.Stat(e.a.HandoffPath()); err != nil {
		t.Fatal(err)
	}
}

func TestApplyListenerNotBound(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	h := hashOf(t, c)
	e.writeStatus(h, handoff.ResultApplied, "", handoff.ListenerStatus{Name: "web", Bound: true},
		handoff.ListenerStatus{Name: "lb", Error: "permission denied"})
	if _, err := e.a.Apply(context.Background(), c); err == nil ||
		!strings.Contains(err.Error(), `listener "lb" (10.0.0.5 port 8443) is not bound: permission denied`) {
		t.Fatalf("got %v", err)
	}
	e.writeStatus(h, handoff.ResultApplied, "", bound("web")...)
	if _, err := e.a.Apply(context.Background(), c); err == nil || !strings.Contains(err.Error(), `listener "lb"`) {
		t.Fatalf("missing listener: %v", err)
	}
}

func TestApplyNotRunning(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	// No status.json at all.
	res, err := e.a.Apply(context.Background(), c)
	if err != nil || !res.Written || res.Acknowledged || !strings.Contains(res.NotRunning, "proxy not running (no ") || e.sleeps != 0 {
		t.Fatalf("no status: %+v %v", res, err)
	}
	// A stale heartbeat, even for the right hash.
	e.writeStatus(hashOf(t, c), handoff.ResultApplied, "", bound("web", "lb")...)
	e.now = e.now.Add(11 * time.Second)
	res, err = e.a.Apply(context.Background(), c)
	if err != nil || res.Written || res.Acknowledged || !strings.Contains(res.NotRunning, "last heartbeat 11s ago") {
		t.Fatalf("stale heartbeat: %+v %v", res, err)
	}
	if p := e.a.Process(); p.Running || p.PID != 99 || p.HeartbeatAge != 11*time.Second || !strings.Contains(p.Reason, "heartbeat") {
		t.Fatalf("process: %+v", p)
	}
	// Garbage in status.json (untrusted input) is not running, not an error.
	if err := os.WriteFile(filepath.Join(e.status, handoff.StatusFile), []byte(`{"pid":1,"extra":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = e.a.Apply(context.Background(), c)
	if err != nil || !strings.Contains(res.NotRunning, "status unreadable") {
		t.Fatalf("garbage status: %+v %v", res, err)
	}
}

func TestApplyProxyStopsWhileWaiting(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	e.writeStatus("", "", "")
	e.onSleep = func(n int) {
		if n == 3 {
			os.Remove(filepath.Join(e.status, handoff.StatusFile))
		}
	}
	res, err := e.a.Apply(context.Background(), c)
	if err != nil || res.NotRunning == "" {
		t.Fatalf("got %+v %v", res, err)
	}
}

func TestApplyTimeout(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	old := strings.Repeat("ab", 32)
	// A live proxy that keeps reporting the old config.
	e.writeStatus(old, handoff.ResultApplied, "", bound("web")...)
	e.onSleep = func(int) { e.writeStatus(old, handoff.ResultApplied, "", bound("web")...) }
	res, err := e.a.Apply(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "did not acknowledge config") ||
		!strings.Contains(err.Error(), "within check_timeout (2s)") || !strings.Contains(err.Error(), "reports config abababababab (applied)") {
		t.Fatalf("got %v", err)
	}
	if res.Acknowledged || e.sleeps != 20 {
		t.Fatalf("result %+v after %d polls (want 2s / 100ms)", res, e.sleeps)
	}
}

func TestApplyContextCancelled(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	e.writeStatus("", "", "")
	ctx, cancel := context.WithCancel(context.Background())
	e.onSleep = func(int) { cancel() }
	if _, err := e.a.Apply(ctx, c); err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("got %v", err)
	}
}

func TestValidate(t *testing.T) {
	e := newEnv(t)
	c := compile(t)
	if err := e.a.Validate(c); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(e.handoff); len(ents) != 0 {
		t.Fatal("Validate touched the handoff directory")
	}
	bad := *c
	bad.Proxy.Listeners = append([]handoff.Listener(nil), c.Proxy.Listeners...)
	bad.Proxy.Listeners[0].Backend = "nope"
	if err := e.a.Validate(&bad); err == nil || !strings.Contains(err.Error(), `proxy.listeners[0].backend: unknown backend "nope"`) {
		t.Fatalf("invalid config: %v", err)
	}

	if err := os.Chmod(e.handoff, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Validate(c); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("group-writable dir: %v", err)
	}
	if _, err := e.a.Apply(context.Background(), c); err == nil {
		t.Fatal("Apply into a group-writable dir")
	}
	if err := os.Remove(e.handoff); err != nil {
		t.Fatal(err)
	}
	if err := e.a.Validate(c); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing dir: %v", err)
	}
}

func TestFreshnessAndRemove(t *testing.T) {
	e := newEnv(t)
	ref := e.now.Add(-time.Minute)
	if err := e.a.WriteFreshness(ref); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(e.handoff, handoff.FreshnessFile))
	if err != nil {
		t.Fatal(err)
	}
	f, err := handoff.DecodeFreshness(b)
	if err != nil || !f.StalenessReference.Equal(ref) || !f.WrittenAt.Equal(e.now) {
		t.Fatalf("freshness: %+v %v", f, err)
	}
	if err := e.a.WriteFreshness(time.Time{}); err == nil {
		t.Fatal("zero reference accepted")
	}

	if err := e.a.Remove(); err != nil {
		t.Fatal("Remove without config.json:", err)
	}
	e.writeStatus("", "", "")
	if _, err := e.a.Apply(context.Background(), compile(t)); err == nil {
		t.Fatal("expected a timeout (no acknowledgement)")
	}
	if err := e.a.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.a.HandoffPath()); !os.IsNotExist(err) {
		t.Fatalf("config.json not removed: %v", err)
	}
}

func TestProcess(t *testing.T) {
	e := newEnv(t)
	if p := e.a.Process(); p.Running || !strings.Contains(p.Reason, "no ") {
		t.Fatalf("no status: %+v", p)
	}
	e.writeStatus(strings.Repeat("cd", 32), handoff.ResultApplied, "")
	e.now = e.now.Add(1500 * time.Millisecond)
	if p := e.a.Process(); !p.Running || p.PID != 99 || p.Version != "v0.3.0" || p.HeartbeatAge != 1500*time.Millisecond ||
		p.Result != handoff.ResultApplied {
		t.Fatalf("running: %+v", p)
	}
}

func TestNewRequiresAbsoluteDirs(t *testing.T) {
	if _, err := New(Options{HandoffDir: "run/x", StatusDir: "/run/y"}); err == nil {
		t.Fatal("relative handoff dir accepted")
	}
}

// The fields added after the first release: compiled with defaults, and
// omitted from config.json when unused (older proxies reject unknown
// fields).
func TestCompileBalancingFeatures(t *testing.T) {
	plain, _ := handoff.Encode(compile(t))
	for _, f := range []string{"weight", "backup", "slow_start", "routes", "per_client", `"mode"`, `"queue"`, `"udp"`, `"type"`, `"tls"`} {
		if strings.Contains(string(plain), f) {
			t.Errorf("config without the new features contains %s", f)
		}
	}

	m := testManifest()
	p := m.Proxy
	w0, w1, w5 := 0, 1, 5
	p.Backends = append(p.Backends,
		config.Backend{Name: "api", SlowStart: dur(30 * time.Second),
			HealthCheck: &config.HealthCheck{Type: config.HealthCheckHTTP, TLS: true, Port: 8443, HTTP: &config.HTTPCheck{ExpectStatus: []int{204}}},
			Servers: []config.Server{
				{Name: "a", Address: "10.0.2.1:443", Weight: &w5, MaxConnections: 100},
				{Name: "b", Address: "10.0.2.2:443", Weight: &w1, Backup: true},
				{Name: "c", Address: "10.0.2.3:443", Weight: &w0},
			}},
		config.Backend{Name: "dns", HealthCheck: &config.HealthCheck{Type: config.HealthCheckUDP, SendHex: "0001", Expect: "ok"},
			Servers: []config.Server{{Name: "d", Address: "10.0.3.1:53"}}})
	p.Listeners = append(p.Listeners,
		config.Listener{Name: "sni", Port: 9443, Routes: []config.ListenerRoute{{SNI: []string{"API.example.com", "*.Example.org"}, Backend: "api"}},
			PerClient: &config.PerClientLimits{MaxConnections: 10, MaxRate: 20}},
		config.Listener{Name: "dns", Port: 53, Mode: config.ProxyModeUDP, Backend: "dns"})
	p.Timeouts.Queue, p.Timeouts.UDP = dur(time.Second), dur(config.DefaultUDPTimeout)

	c, err := Compile(Input{Manifest: m, ManifestSHA256: sha, Lists: testLists(t), Local: testLocal()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handoff.Encode(c); err != nil {
		t.Fatalf("compiled config does not validate: %v", err)
	}
	if to := c.Proxy.Timeouts; to.Queue.D() != time.Second || to.UDP != 0 || to.ClientHello != 0 {
		t.Errorf("timeouts: %+v", to)
	}
	api, dns := c.Proxy.Backends[1], c.Proxy.Backends[2]
	if api.SlowStart.D() != 30*time.Second || api.HealthCheck.Type != "http" || !api.HealthCheck.TLS || api.HealthCheck.Port != 8443 ||
		api.HealthCheck.HTTP == nil || api.HealthCheck.HTTP.Path != "/" || api.HealthCheck.HTTP.ExpectStatus[0] != 204 {
		t.Errorf("api: %+v %+v", api, api.HealthCheck.HTTP)
	}
	if s := api.Servers; s[0].W() != 5 || s[0].MaxConnections != 100 || s[1].Weight != nil || !s[1].Backup || s[2].W() != 0 {
		t.Errorf("api servers: %+v", s)
	}
	if hc := dns.HealthCheck; hc.Type != "udp" || hc.Send != "0001" || hc.Expect != "6f6b" {
		t.Errorf("dns check: %+v", hc)
	}
	sni, udp := c.Proxy.Listeners[2], c.Proxy.Listeners[3]
	if sni.Backend != "" || len(sni.Routes) != 1 || strings.Join(sni.Routes[0].SNI, ",") != "api.example.com,*.example.org" ||
		sni.PerClient == nil || sni.PerClient.MaxConnections != 10 || sni.PerClient.RatePeriod.D() != config.DefaultRatePeriod {
		t.Errorf("sni listener: %+v %+v", sni, sni.PerClient)
	}
	if udp.Mode != handoff.ModeUDP {
		t.Errorf("udp listener: %+v", udp)
	}
}
