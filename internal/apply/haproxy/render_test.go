package haproxy

import (
	"bytes"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func dur(d time.Duration) *config.Duration { return &config.Duration{Duration: d} }

// golden compares got with testdata/<name>, or rewrites it with -update.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/apply/haproxy -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the rendered output:\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}

func TestRenderGolden(t *testing.T) {
	off := false
	tests := []struct {
		name string
		in   Input
	}{
		{
			name: "simple",
			in: Input{Proxy: &config.Proxy{
				Listeners: []config.Listener{{Name: "web", Port: 443, Backend: "app"}},
				Backends: []config.Backend{{Name: "app", Servers: []config.Server{
					{Name: "a1", Address: "10.0.1.10:443"}, {Name: "a2", Address: "10.0.1.11:443"}}}},
			}},
		},
		{
			name: "full",
			in: Input{
				Proxy: &config.Proxy{
					Listeners: []config.Listener{
						{Name: "direct", Port: 8443, Address: "10.0.0.5", Mode: "tcp", Backend: "app"},
						{Name: "via-lb", Port: 9443, Address: "::", Backend: "app", AcceptProxy: true,
							Allow: []string{"partners", "office"}, Deny: []string{"abuse"}},
						{Name: "deny-only", Port: 10443, Address: "2001:db8::5", Backend: "legacy", Deny: []string{"abuse"}},
					},
					Backends: []config.Backend{
						{Name: "app", Balance: "leastconn", SendProxyV2: true,
							HealthCheck: &config.HealthCheck{Interval: dur(500 * time.Millisecond), Fall: 5, Rise: 1},
							Servers:     []config.Server{{Name: "a1", Address: "app-1.internal:8443"}, {Name: "a2", Address: "[2001:db8::10]:8443"}}},
						{Name: "legacy", Balance: "source", HealthCheck: &config.HealthCheck{Enabled: &off},
							Servers: []config.Server{{Name: "l1", Address: "192.0.2.10:443"}}},
					},
					Timeouts: &config.ProxyTimeouts{Connect: dur(3 * time.Second), Client: dur(90 * time.Second), Server: dur(time.Hour)},
				},
				Lists: map[string]lists.List{
					"partners": {V4: pfx("198.51.100.0/24"), V6: pfx("2001:db8:100::/48")},
					"office":   {V4: pfx("203.0.113.7/32")},
					"abuse":    {V4: pfx("192.0.2.0/25", "192.0.2.200/32")},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Render(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			var all bytes.Buffer
			for _, p := range c.Paths() {
				all.WriteString("==> " + p + " <==\n")
				all.Write(c.Files[p])
			}
			golden(t, tc.name+".golden", all.Bytes())
			again, err := Render(tc.in)
			if err != nil || again.Hash != c.Hash {
				t.Fatalf("render is not deterministic: %v", err)
			}
		})
	}
}

func TestRenderACLContent(t *testing.T) {
	c, err := Render(Input{
		Proxy: &config.Proxy{
			Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", AcceptProxy: true, Allow: []string{"ok"}, Deny: []string{"empty"}}},
			Backends:  []config.Backend{{Name: "b", Servers: []config.Server{{Name: "s", Address: "127.0.0.1:2"}}}},
		},
		Lists: map[string]lists.List{
			"ok":    {V4: pfx("10.0.0.0/8", "192.0.2.1/32"), V6: pfx("2001:db8::/32", "2001:db8:1::1/128")},
			"empty": {},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "# nfsync list \"ok\": 4 prefixes\n10.0.0.0/8\n192.0.2.1/32\n2001:db8::/32\n2001:db8:1::1/128\n"
	if got := string(c.Files["lists/ok.acl"]); got != want {
		t.Errorf("ok.acl:\n%s\nwant:\n%s", got, want)
	}
	if got := string(c.Files["lists/empty.acl"]); got != "# nfsync list \"empty\": 0 prefixes\n" {
		t.Errorf("empty.acl: %q", got)
	}
	cfg := string(c.Files[ConfigFile])
	// Deny before allow, both evaluated after the PROXY header (session).
	deny := strings.Index(cfg, "tcp-request session reject if nfsync_deny")
	allow := strings.Index(cfg, "tcp-request session reject unless nfsync_allow")
	if deny < 0 || allow < 0 || deny > allow {
		t.Errorf("want deny rule before allow rule, in the session phase:\n%s", cfg)
	}
	if strings.Contains(cfg, "tcp-request connection") {
		t.Errorf("accept_proxy listener must not filter in the connection phase:\n%s", cfg)
	}
}

func TestRenderHashChangesWithLists(t *testing.T) {
	in := func(l lists.List) Input {
		return Input{
			Proxy: &config.Proxy{
				Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", Deny: []string{"d"}}},
				Backends:  []config.Backend{{Name: "b", Servers: []config.Server{{Name: "s", Address: "127.0.0.1:2"}}}},
			},
			Lists: map[string]lists.List{"d": l},
		}
	}
	a, _ := Render(in(lists.List{V4: pfx("192.0.2.1/32")}))
	b, _ := Render(in(lists.List{V4: pfx("192.0.2.2/32")}))
	if a.Hash == b.Hash {
		t.Fatal("hash ignores list content")
	}
	if !bytes.Equal(a.Files[ConfigFile], b.Files[ConfigFile]) {
		t.Fatal("list content must only change the ACL file")
	}
}

func TestRenderErrors(t *testing.T) {
	be := []config.Backend{{Name: "b", Servers: []config.Server{{Name: "s", Address: "127.0.0.1:2"}}}}
	for _, tc := range []struct {
		name string
		in   Input
		want string
	}{
		{"nil", Input{}, "no proxy stanza"},
		{"missing backend", Input{Proxy: &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "x"}}, Backends: be}}, `backend "x" is not defined`},
		{"udp", Input{Proxy: &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", Mode: "udp"}}, Backends: be}}, `mode "udp" is not supported`},
		{"missing list", Input{Proxy: &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", Deny: []string{"d"}}}, Backends: be}}, `list "d" has no content`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Render(tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCheckAddr(t *testing.T) {
	for _, tc := range []struct {
		l    Listener
		want string
	}{
		{Listener{Port: 80}, "127.0.0.1:80"},
		{Listener{Port: 80, Address: "::"}, "127.0.0.1:80"},
		{Listener{Port: 80, Address: "0.0.0.0"}, "127.0.0.1:80"},
		{Listener{Port: 80, Address: "10.0.0.5"}, "10.0.0.5:80"},
		{Listener{Port: 80, Address: "2001:db8::5"}, "[2001:db8::5]:80"},
	} {
		if got := tc.l.CheckAddr(); got != tc.want {
			t.Errorf("%+v: got %s, want %s", tc.l, got, tc.want)
		}
	}
}

func TestHDur(t *testing.T) {
	for d, want := range map[time.Duration]string{
		500 * time.Millisecond: "500ms", 2 * time.Second: "2s", 90 * time.Second: "90s",
		10 * time.Minute: "10m", 2 * time.Hour: "2h", 1500 * time.Millisecond: "1500ms", time.Microsecond: "1ms",
	} {
		if got := hDur(dur(d), 0); got != want {
			t.Errorf("%s: got %s, want %s", d, got, want)
		}
	}
	if got := hDur(nil, 5*time.Second); got != "5s" {
		t.Errorf("default: %s", got)
	}
}

// TestRenderRejectsInjection: manifest strings that bypassed validation
// must not add HAProxy directives or escape the config directory.
func TestRenderRejectsInjection(t *testing.T) {
	inj := "x\n    external-check command /tmp/pwn"
	srv := func(name, addr string) []config.Backend {
		return []config.Backend{{Name: "b", Servers: []config.Server{{Name: name, Address: addr}}}}
	}
	ls := map[string]lists.List{"d": {}}
	for _, tc := range []struct {
		name string
		p    *config.Proxy
	}{
		{"listener name", &config.Proxy{Listeners: []config.Listener{{Name: inj, Port: 1, Backend: "b"}}, Backends: srv("s", "127.0.0.1:2")}},
		{"backend name", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: inj}},
			Backends: []config.Backend{{Name: inj, Servers: []config.Server{{Name: "s", Address: "127.0.0.1:2"}}}}}},
		{"server name", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b"}}, Backends: srv(inj, "127.0.0.1:2")}},
		{"server address", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b"}}, Backends: srv("s", "127.0.0.1:2\n    lua-load /tmp/x.lua")}},
		{"server host", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b"}}, Backends: srv("s", "a b:2")}},
		{"balance", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b"}},
			Backends: []config.Backend{{Name: "b", Balance: "roundrobin\n    setenv X y", Servers: []config.Server{{Name: "s", Address: "127.0.0.1:2"}}}}}},
		{"list path", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", Deny: []string{"../../etc/x"}}}, Backends: srv("s", "127.0.0.1:2")}},
		{"list newline", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Backend: "b", Allow: []string{"d\n    lua-load /x"}}}, Backends: srv("s", "127.0.0.1:2")}},
		{"address", &config.Proxy{Listeners: []config.Listener{{Name: "l", Port: 1, Address: "1.2.3.4 ssl crt /etc/shadow", Backend: "b"}}, Backends: srv("s", "127.0.0.1:2")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := map[string]lists.List{}
			for k, v := range ls {
				l[k] = v
			}
			for _, li := range tc.p.Listeners {
				for _, n := range li.Lists() {
					l[n] = lists.List{}
				}
			}
			c, err := Render(Input{Proxy: tc.p, Lists: l})
			if err == nil {
				t.Fatalf("rendered:\n%s", c.Files[ConfigFile])
			}
		})
	}
}
