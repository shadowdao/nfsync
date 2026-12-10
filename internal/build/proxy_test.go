package build

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shadowdao/nfsync/internal/config"
)

const proxyProject = `{
  "environment": "prod",
  "policies": [
    {"name": "public-web", "ports": {"tcp": [443]}, "mode": "deny_listed", "deny": ["abuse"]},
  ],
  "lists": {
    "office-vpn": {"file": "lists/office-vpn.txt"},
    "abuse": {"file": "feeds/abuse.txt"},
  },
  "proxy": {
    "listeners": [
      {"name": "web", "port": 443, "backend": "app"},
      {"name": "via-lb", "port": 8443, "backend": "app", "accept_proxy": true, "allow": ["office-vpn"], "deny": ["abuse"]},
    ],
    "backends": [{"name": "app", "servers": [{"name": "a1", "address": "10.0.1.10:443"}]}],
  },
}
`

func TestBuildProxyStanza(t *testing.T) {
	dir := writeProject(t, proxyProject, defaultFiles())
	res := mustBuild(t, dir, Options{Version: 7})
	p := res.Manifest.Proxy
	if p == nil || len(p.Listeners) != 2 || p.Listeners[1].Allow[0] != "office-vpn" {
		t.Fatalf("proxy stanza not copied: %+v", p)
	}
	if !bytes.Contains(res.ManifestJSON, []byte(`"accept_proxy": true`)) {
		t.Fatalf("manifest JSON:\n%s", res.ManifestJSON)
	}
	// The manifest round-trips through the agent's strict parser.
	m, err := config.ParseManifest(res.ManifestJSON)
	if err != nil || m.Proxy == nil {
		t.Fatalf("parse: %v", err)
	}
	// The listener port 8443 has no filter policy: a warning.
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "proxy.listeners[1].port: tcp port 8443 is not covered by a filter policy") {
			found = true
		}
	}
	if !found {
		t.Errorf("warnings: %q", res.Warnings)
	}
}

func TestBuildProxyErrorsHaveProjectPaths(t *testing.T) {
	proj := strings.Replace(proxyProject, `{"name": "web", "port": 443, "backend": "app"}`,
		`{"name": "web", "port": 443, "backend": "nope", "mode": "http"}`, 1)
	dir := writeProject(t, proj, defaultFiles())
	p, err := LoadProject(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Build(dir, p, Options{Now: testNow})
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{
		`nfsync.project.json: proxy.listeners[0].mode: "http" is not supported`,
		`nfsync.project.json: proxy.listeners[0].backend: backend "nope" is not defined in proxy.backends`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q\nlacks %q", err, want)
		}
	}
}

func TestDiffProxy(t *testing.T) {
	oldR, newR := diffFixture(t)
	oldR.Manifest.Proxy = &config.Proxy{
		Listeners: []config.Listener{{Name: "web", Port: 443, Backend: "app"}, {Name: "gone", Port: 80, Backend: "app"}},
		Backends:  []config.Backend{{Name: "app", Servers: []config.Server{{Name: "a1", Address: "10.0.1.10:443"}}}},
	}
	newR.Manifest.Proxy = &config.Proxy{
		Listeners:       []config.Listener{{Name: "web", Port: 8443, Backend: "app"}, {Name: "new", Port: 9443, Backend: "app", AcceptProxy: true}},
		Backends:        []config.Backend{{Name: "app", Balance: "leastconn", Servers: []config.Server{{Name: "a2", Address: "10.0.1.11:443"}}}},
		Timeouts:        &config.ProxyTimeouts{Connect: &config.Duration{Duration: 3e9}},
		ResolveInterval: &config.Duration{Duration: 10e9},
	}
	d := Diff(oldR, newR)
	var got []string
	for _, p := range d.Proxy {
		got = append(got, p.Status+" "+p.label())
	}
	want := "removed listener gone,added listener new,changed listener web,changed backend app,changed timeouts,changed settings"
	if strings.Join(got, ",") != want {
		t.Fatalf("proxy diff: %q, want %q", strings.Join(got, ","), want)
	}
	if c := d.Proxy[2].Changes; len(c) != 1 || c[0].Field != "port" || c[0].Old != "443" || c[0].New != "8443" {
		t.Errorf("web changes: %+v", c)
	}
	if c := d.Proxy[5].Changes; len(c) != 1 || c[0].Field != "resolve_interval" || c[0].Old != "" || c[0].New != `"10s"` {
		t.Errorf("settings changes: %+v", c)
	}
	var b strings.Builder
	if err := d.WriteText(&b, 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"\nProxy:\n", "  changed listener web\n      port: 443 -> 8443\n",
		`      servers: [{"name":"a1","address":"10.0.1.10:443"}] -> [{"name":"a2","address":"10.0.1.11:443"}]`} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("text lacks %q:\n%s", s, b.String())
		}
	}
	b.Reset()
	if err := d.WriteMarkdown(&b, 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "#### Proxy") || !strings.Contains(b.String(), "| `listener web` | changed | port | `443` | `8443` |") {
		t.Errorf("markdown:\n%s", b.String())
	}

	// A proxy-only change counts as a change.
	same, _ := diffFixture(t)
	same2, _ := diffFixture(t)
	same2.Manifest.Proxy = newR.Manifest.Proxy
	if d := Diff(same, same2); !d.HasChanges() || len(d.Proxy) == 0 {
		t.Fatal("proxy-only change not detected")
	}
	if d := Diff(same, same); len(d.Proxy) != 0 {
		t.Fatalf("no-change diff: %+v", d.Proxy)
	}
}
