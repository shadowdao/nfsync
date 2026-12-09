package config

import (
	"strconv"
	"strings"
	"testing"
)

func TestManifestProxyValid(t *testing.T) {
	m, err := ParseManifest(readTestdata(t, "manifest_proxy.json"))
	if err != nil {
		t.Fatal(err)
	}
	warnings, err := ValidateManifest(m, ValidateOptions{Environment: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings: %q", warnings)
	}
	if l := m.Proxy.Listeners[1]; !l.AcceptProxy || l.Address != "::" || strings.Join(l.Lists(), ",") != "blocklist-abuse,partners" {
		t.Errorf("listener: %+v", l)
	}
}

// proxyManifest builds a manifest with filter lists a and b, a deny_listed
// policy on tcp/443 using a, and the given proxy stanza.
func proxyManifest(proxy string) []byte {
	return []byte(`{"schema_version":1,"version":7,"environment":"prod","expires":"2030-01-01T00:00:00Z",` +
		`"filter":{"policies":[{"name":"web","ports":{"tcp":[443]},"mode":"deny_listed","deny":["a"]}],"lists":{` + listA + `,` + listB + `}},` +
		`"proxy":` + proxy + `}`)
}

const okBackend = `{"name":"app","servers":[{"name":"s1","address":"10.0.0.1:443"}]}`

func TestValidateProxy(t *testing.T) {
	tests := []struct {
		name     string
		proxy    string
		errs     []string
		warnings []string
	}{
		{name: "minimal", proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"}],"backends":[` + okBackend + `]}`},
		{
			name:  "udp and http listeners",
			proxy: `{"listeners":[{"name":"dns","port":443,"mode":"udp","backend":"app"},{"name":"h","port":444,"mode":"http","backend":"app"},{"name":"x","port":445,"mode":"sctp","backend":"app"}],"backends":[` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[0].mode: "udp" is not supported: UDP is not proxied by nfsync: put a UDP listener on the load balancer`,
				`docs/proxy-mode.md#udp`,
				`proxy.listeners[1].mode: "http" is not supported (only "tcp")`,
				`proxy.listeners[2].mode: invalid mode "sctp": must be "tcp"`,
			},
		},
		{
			name: "names, ports, references",
			proxy: `{"listeners":[` +
				`{"name":"web","port":443,"backend":"app"},` +
				`{"name":"web","port":443,"backend":"nope"},` +
				`{"name":"Bad","port":0,"backend":"app","allow":["zz","a","a"]},` +
				`{"name":"v6","port":70000,"address":"fe80::1%eth0","backend":"app"}` +
				`],"backends":[` + okBackend + `,` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[1].name: duplicate listener name "web" (also proxy.listeners[0])`,
				`proxy.listeners[1].port: port 443 is also bound by proxy.listeners[0]`,
				`proxy.listeners[1].backend: backend "nope" is not defined in proxy.backends`,
				`proxy.listeners[2].name: invalid listener name "Bad"`,
				`proxy.listeners[2].port: invalid port 0 (must be 1-65535)`,
				`proxy.listeners[2].allow[0]: list "zz" is not defined in filter.lists`,
				`proxy.listeners[2].allow[2]: list "a" listed twice`,
				`proxy.listeners[3].port: invalid port 70000`,
				`proxy.listeners[3].address: invalid IP address "fe80::1%eth0": zones are not allowed`,
				`proxy.backends[1].name: duplicate backend name "app" (also proxy.backends[0])`,
			},
		},
		{
			name: "same port on distinct addresses",
			proxy: `{"listeners":[{"name":"a","port":443,"address":"10.0.0.1","backend":"app"},` +
				`{"name":"b","port":443,"address":"10.0.0.2","backend":"app"},` +
				`{"name":"c","port":443,"address":"2001:db8::1","backend":"app"}],"backends":[` + okBackend + `]}`,
		},
		{
			name:  "wildcard conflicts",
			proxy: `{"listeners":[{"name":"a","port":443,"address":"10.0.0.1","backend":"app"},{"name":"b","port":443,"backend":"app"},{"name":"c","port":443,"address":"::","backend":"app"}],"backends":[` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[1].port: port 443 is also bound by proxy.listeners[0]`,
				`proxy.listeners[2].port: port 443 is also bound by proxy.listeners[0]`,
			},
		},
		{
			name: "backends and servers",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"}],"backends":[` +
				`{"name":"app","balance":"random","servers":[` +
				`{"name":"s1","address":"10.0.0.1"},{"name":"s1","address":"10.0.0.1:0"},` +
				`{"name":"s3","address":"[10.0.0.1]:443"},{"name":"s4","address":"bad_host:443"},` +
				`{"name":"s5","address":"2001:db8::1:443"},{"name":"s6","address":"app.example:443"},{"name":"s7","address":"app.example:443"}],` +
				`"health_check":{"interval":"0s","fall":-1,"rise":101}},` +
				`{"name":"empty","servers":[]}],"timeouts":{"connect":"0s"}}`,
			errs: []string{
				`proxy.backends[0].balance: invalid balance "random"`,
				`proxy.backends[0].servers[0].address: invalid address "10.0.0.1": want host:port`,
				`proxy.backends[0].servers[1].name: duplicate server name "s1"`,
				`proxy.backends[0].servers[1].address: invalid port in "10.0.0.1:0"`,
				`proxy.backends[0].servers[2].address: invalid address "[10.0.0.1]:443": brackets are for IPv6 only`,
				`proxy.backends[0].servers[3].address: invalid host "bad_host"`,
				`proxy.backends[0].servers[4].address: invalid address "2001:db8::1:443"`,
				`proxy.backends[0].health_check.interval: must be at least 1ms`,
				`proxy.backends[0].health_check.fall: must be 1-100`,
				`proxy.backends[0].health_check.rise: must be 1-100`,
				`proxy.backends[1].servers: at least one server is required`,
				`proxy.timeouts.connect: must be at least 1ms`,
			},
			warnings: []string{
				`proxy.backends[0].servers[6].address: app.example:443 is also proxy.backends[0].servers[5]`,
				`proxy.backends[1]: backend is not used by any listener`,
			},
		},
		{
			name:  "no listeners",
			proxy: `{"listeners":[],"backends":[` + okBackend + `]}`,
			errs:  []string{`proxy.listeners: at least one listener is required`},
		},
		{
			name:  "warnings",
			proxy: `{"listeners":[{"name":"lb","port":8443,"backend":"app","accept_proxy":true}],"backends":[` + okBackend + `]}`,
			warnings: []string{
				`proxy.listeners[0]: accept_proxy without allow or deny lists: no client filtering`,
				`proxy.listeners[0].port: tcp port 8443 is not covered by a filter policy`,
				`filter.lists.b: list is not referenced by any policy or proxy listener`,
			},
		},
		{
			name:  "lists used by listeners count as used",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app","allow":["b"]}],"backends":[` + okBackend + `]}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := ParseManifest(proxyManifest(tc.proxy))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			warnings, err := ValidateManifest(m, ValidateOptions{})
			wantErrs(t, err, tc.errs)
			ws := strings.Join(warnings, "\n")
			for _, w := range tc.warnings {
				if !strings.Contains(ws, w) {
					t.Errorf("warnings lack %q:\n%s", w, ws)
				}
			}
			if len(tc.warnings) == 0 && len(tc.errs) == 0 && strings.Contains(ws, "proxy.") {
				t.Errorf("unexpected proxy warnings:\n%s", ws)
			}
		})
	}
}

func TestValidateProxyWithoutFilter(t *testing.T) {
	m, err := ParseManifest([]byte(`{"schema_version":1,"version":7,"environment":"prod","expires":"2030-01-01T00:00:00Z",` +
		`"proxy":{"listeners":[{"name":"web","port":443,"backend":"app","deny":["a"]}],"backends":[` + okBackend + `]}}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ValidateManifest(m, ValidateOptions{})
	wantErrs(t, err, []string{`proxy.listeners[0].deny[0]: list "a" is not defined (no filter stanza; lists live in filter.lists)`})
}

func TestParseManifestProxyStrict(t *testing.T) {
	_, err := ParseManifest(proxyManifest(`{"listeners":[{"name":"web","port":"443","backend":"app","acept_proxy":true}],"backends":[{"name":"app","servers":[{"name":"s1"}]}]}`))
	wantErrs(t, err, []string{
		`proxy.listeners[0].port: must be an integer, got a string`,
		`proxy.listeners[0].acept_proxy: unknown field (did you mean "accept_proxy"?)`,
		`proxy.backends[0].servers[0].address: required field missing`,
	})
}

func TestValidateListSizesProxyAllow(t *testing.T) {
	m, err := ParseManifest(proxyManifest(`{"listeners":[{"name":"lb","port":443,"backend":"app","accept_proxy":true,"allow":["b"]}],"backends":[` + okBackend + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	err = ValidateListSizes(m, map[string]int{"a": 1, "b": 0}, nil, 50)
	wantErrs(t, err, []string{`proxy.listeners[0].allow: listener "lb" has only empty allow lists; HAProxy would reject every client`})
	err = ValidateListSizes(m, map[string]int{"a": 1, "b": 10}, map[string]int{"b": 100}, 50)
	wantErrs(t, err, []string{`filter.lists.b: allow list shrank by 90%`})
}

func TestProxyModeAgentConfig(t *testing.T) {
	cfg, err := LoadAgentConfig("", map[string]string{
		"NFSYNC_ENVIRONMENT":          "prod",
		"NFSYNC_SOURCE_URL":           "/srv/nfsync",
		"NFSYNC_PUBLIC_KEYS":          "k1:" + testKey,
		"NFSYNC_MODE":                 "proxy",
		"NFSYNC_PROXY_HAPROXY_BIN":    "/usr/sbin/haproxy",
		"NFSYNC_PROXY_RELOAD_COMMAND": `["/bin/sh","-c","kill -USR2 $(cat /run/haproxy.pid)"]`,
		"NFSYNC_PROXY_CHECK_TIMEOUT":  "3s",
	}, AgentFlags{ProxyConfigDir: "/run/nfsync/haproxy"})
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Proxy
	if cfg.Mode != ModeProxy || p.HAProxyBin != "/usr/sbin/haproxy" || p.ConfigDir != "/run/nfsync/haproxy" ||
		len(p.ReloadCommand) != 3 || p.ReloadCommand[2] != "kill -USR2 $(cat /run/haproxy.pid)" || p.CheckTimeout.Duration != 3e9 {
		t.Fatalf("proxy config: %+v", p)
	}
}

func TestParseServerAddress(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1:443": "10.0.0.1 443", "[2001:db8::1]:8443": "2001:db8::1 8443", "app.example.com:80": "app.example.com 80",
		"localhost:1": "localhost 1", "app.example.com.:80": "app.example.com. 80",
	} {
		h, p, err := ParseServerAddress(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := h + " " + strconv.Itoa(p); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
	for _, in := range []string{"", "10.0.0.1", ":443", "a b:1", "-x:1", "[fe80::1%eth0]:1", "x:65536", "x:-1"} {
		if _, _, err := ParseServerAddress(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
