package config

import (
	"errors"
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
			name:  "http and unknown modes",
			proxy: `{"listeners":[{"name":"h","port":444,"mode":"http","backend":"app"},{"name":"x","port":445,"mode":"sctp","backend":"app"}],"backends":[` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[0].mode: "http" is not supported (only "tcp" and "udp")`,
				`proxy.listeners[1].mode: invalid mode "sctp": must be "tcp" or "udp"`,
			},
		},
		{
			name: "udp listener",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"},{"name":"dns","port":443,"mode":"udp","backend":"dns"}],"backends":[` + okBackend +
				`,{"name":"dns","servers":[{"name":"d1","address":"10.0.0.2:53"}],"health_check":{"type":"udp","send_hex":"00","expect":"x"}}]}`,
			warnings: []string{`proxy.listeners[1].port: udp port 443 is not covered by a filter policy`},
		},
		{
			name: "udp listener restrictions",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app","routes":[{"sni":["a.example"],"backend":"dns"}]},` +
				`{"name":"dns","port":53,"mode":"udp","backend":"dns","accept_proxy":true,"routes":[{"sni":["x.example"],"backend":"dns"}]},` +
				`{"name":"dns2","port":54,"mode":"udp","backend":"dns2"}],"backends":[` + okBackend +
				`,{"name":"dns","servers":[{"name":"d1","address":"10.0.0.2:53"}],"health_check":{"enabled":false}}` +
				`,{"name":"dns2","servers":[{"name":"d1","address":"10.0.0.2:53"}]}]}`,
			errs: []string{
				`proxy.backends[1]: used by both tcp and udp listeners`,
				`proxy.backends[2].health_check: required on a backend of udp listeners`,
				`proxy.listeners[1].accept_proxy: not valid on a udp listener`,
				`proxy.listeners[1].routes: not valid on a udp listener`,
			},
		},
		{
			name: "routes",
			proxy: `{"listeners":[{"name":"web","port":443,"routes":[{"sni":["api.example.com","*.Example.com"],"backend":"app"},` +
				`{"sni":["*.example.com","bad name",""],"backend":"nope"},{"sni":[],"backend":"app"}]}],"backends":[` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[0].routes[1].sni[0]: server name "*.example.com" is also in proxy.listeners[0].routes[0].sni[1]`,
				`proxy.listeners[0].routes[1].sni[1]: invalid server name "bad name"`,
				`proxy.listeners[0].routes[1].sni[2]: invalid server name ""`,
				`proxy.listeners[0].routes[1].backend: backend "nope" is not defined`,
				`proxy.listeners[0].routes[2].sni: at least one server name is required`,
			},
		},
		{
			name:  "routes without default backend",
			proxy: `{"listeners":[{"name":"web","port":443,"routes":[{"sni":["*.example.com"],"backend":"app"}]}],"backends":[` + okBackend + `]}`,
		},
		{
			name: "per_client",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app","per_client":{"max_rate":5,"rate_period":"10m"}},` +
				`{"name":"w2","port":444,"backend":"app","per_client":{}},` +
				`{"name":"w3","port":445,"backend":"app","per_client":{"max_connections":-1,"max_rate":0,"rate_period":"500ms"}}],"backends":[` + okBackend + `]}`,
			errs: []string{
				`proxy.listeners[1].per_client: set max_connections, max_rate or both`,
				`proxy.listeners[2].per_client.max_connections: must not be negative`,
				`proxy.listeners[2].per_client.rate_period: must be 1s-1h0m0s`,
			},
			warnings: []string{`tcp port 444 is not covered`},
		},
		{
			name: "server settings",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"},{"name":"w2","port":443,"address":"::1","backend":"b2"}],"backends":[` +
				`{"name":"app","balance":"source","slow_start":"30s","servers":[{"name":"s1","address":"10.0.0.1:443","weight":0},{"name":"s2","address":"10.0.0.2:443","backup":true}]},` +
				`{"name":"b2","servers":[{"name":"s1","address":"10.0.0.1:443","weight":257,"max_connections":-1}]}]}`,
			errs: []string{
				`proxy.backends[1].servers[0].weight: must be 0-256`,
				`proxy.backends[1].servers[0].max_connections: must not be negative`,
			},
			warnings: []string{
				`proxy.backends[0].servers: no server takes connections normally`,
				`proxy.backends[0].slow_start: not used with balance "source"`,
			},
		},
		{
			name: "health checks",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"}],"backends":[` +
				`{"name":"app","servers":[{"name":"s1","address":"10.0.0.1:443"}],"health_check":{"type":"http","port":70000,"send":"x","http":{"path":"no-slash","host":"a b","expect_status":[200,99]}}},` +
				`{"name":"b2","servers":[{"name":"s1","address":"10.0.0.1:443"}],"health_check":{"type":"udp","send":"a","send_hex":"00","expect_hex":"zz","http":{}}},` +
				`{"name":"b3","servers":[{"name":"s1","address":"10.0.0.1:443"}],"health_check":{"type":"icmp"}}]}`,
			errs: []string{
				`proxy.backends[0].health_check.port: must be 1-65535`,
				`proxy.backends[0].health_check: send and expect are for "tcp" and "udp" checks`,
				`proxy.backends[0].health_check.http.path: invalid path "no-slash"`,
				`proxy.backends[0].health_check.http.host: invalid host "a b"`,
				`proxy.backends[0].health_check.http.expect_status[1]: invalid status 99`,
				`proxy.backends[1].health_check.type: "udp" checks are only for backends of udp listeners`,
				`proxy.backends[1].health_check.send: set send or send_hex, not both`,
				`proxy.backends[1].health_check.expect_hex: invalid hex`,
				`proxy.backends[1].health_check.http: only valid with type "http"`,
				`proxy.backends[2].health_check.type: invalid type "icmp"`,
			},
		},
		{
			name: "valid health checks",
			proxy: `{"listeners":[{"name":"web","port":443,"backend":"app"},{"name":"w2","port":443,"address":"::1","backend":"b2"}],"backends":[` +
				`{"name":"app","servers":[{"name":"s1","address":"10.0.0.1:443"}],"health_check":{"type":"http","tls":true,"port":8443,"http":{"path":"/healthz?x=1","host":"app.example.com","expect_status":[204]}}},` +
				`{"name":"b2","servers":[{"name":"s1","address":"10.0.0.1:443"}],"health_check":{"send":"PING\r\n","expect":"PONG"}}]}`,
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
	wantErrs(t, err, []string{`proxy.listeners[0].allow: listener "lb" has only empty allow lists; the proxy would reject every client`})
	err = ValidateListSizes(m, map[string]int{"a": 1, "b": 10}, map[string]int{"b": 100}, 50)
	wantErrs(t, err, []string{`filter.lists.b: allow list shrank by 90%`})
}

func TestProxyModeAgentConfig(t *testing.T) {
	cfg, err := LoadAgentConfig("", map[string]string{
		"NFSYNC_ENVIRONMENT":           "prod",
		"NFSYNC_SOURCE_URL":            "/srv/nfsync",
		"NFSYNC_PUBLIC_KEYS":           "k1:" + testKey,
		"NFSYNC_MODE":                  "proxy",
		"NFSYNC_PROXY_HANDOFF_DIR":     "/run/a",
		"NFSYNC_PROXY_STATUS_DIR":      "/run/b",
		"NFSYNC_PROXY_MAX_CONNECTIONS": "100",
		"NFSYNC_PROXY_LOG_CONNECTIONS": "denied",
		"NFSYNC_PROXY_LOG_RATE":        "5",
		"NFSYNC_PROXY_CHECK_TIMEOUT":   "3s",
		"NFSYNC_REVOCATION_METHODS":    "rules,proxy",
	}, AgentFlags{ProxyStatusDir: "/run/c", ProxyLogRate: new(7)})
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Proxy
	if cfg.Mode != ModeProxy || p.HandoffDir != "/run/a" || p.StatusDir != "/run/c" || *p.MaxConnections != 100 ||
		p.LogConnections != "denied" || *p.LogRate != 7 || p.CheckTimeout.Duration != 3e9 {
		t.Fatalf("proxy config: %+v", p)
	}
	if strings.Join(cfg.Revocation.Methods, ",") != "rules,proxy" {
		t.Fatalf("revocation methods: %v", cfg.Revocation.Methods)
	}
}

func TestAgentConfigRejectsHAProxySettings(t *testing.T) {
	_, err := ParseAgentConfig([]byte(`{"proxy":{"haproxy_bin":"haproxy","config_dir":"/etc/haproxy/nfsync",` +
		`"reload_command":["systemctl","reload","haproxy"],"check_timeout":"5s","handof_dir":"/run/x"}}`))
	wantErrs(t, err, []string{
		`proxy.haproxy_bin: removed: HAProxy is no longer used`,
		`proxy.config_dir: removed: HAProxy is no longer used`,
		`proxy.reload_command: removed: HAProxy is no longer used`,
		`proxy.handof_dir: unknown field (did you mean "handoff_dir"?)`,
	})
	if !errors.Is(err, ErrRemoved) {
		t.Errorf("not ErrRemoved: %v", err)
	}
}

func TestValidateProxyListenerPolicy(t *testing.T) {
	tests := []struct {
		name          string
		listener      string
		allowFailOpen bool
		errs          []string
		warnings      []string
	}{
		{
			name: "valid on a filtered listener",
			listener: `{"name":"lb","port":443,"backend":"app","accept_proxy":true,"deny":["a"],"max_connections":100,` +
				`"max_staleness":"1h","on_failure":"closed_new","revocation":{"drop_established":false,"max_kills":10}}`,
		},
		{
			name:     "needs lists",
			listener: `{"name":"web","port":443,"backend":"app","max_staleness":"1h","on_failure":"closed","revocation":{"max_kills":1}}`,
			errs: []string{
				`proxy.listeners[0].on_failure: only valid on a listener with allow or deny lists`,
				`proxy.listeners[0].max_staleness: only valid on a listener with allow or deny lists`,
				`proxy.listeners[0].revocation: only valid on a listener with allow or deny lists`,
			},
		},
		{
			name: "bad values",
			listener: `{"name":"lb","port":443,"backend":"app","allow":["b"],"max_connections":-1,"max_staleness":"0s",` +
				`"on_failure":"maybe","revocation":{"methods":["conntrack"],"max_kills":-1}}`,
			errs: []string{
				`proxy.listeners[0].max_connections: must not be negative`,
				`proxy.listeners[0].max_staleness: must be a positive duration`,
				`proxy.listeners[0].on_failure: invalid value "maybe"`,
				`proxy.listeners[0].revocation.methods: not allowed on proxy listeners`,
				`proxy.listeners[0].revocation.max_kills: must not be negative`,
			},
		},
		{
			name:     "fail-open not permitted",
			listener: `{"name":"lb","port":443,"backend":"app","allow":["b"],"on_failure":"open","max_staleness":"1h"}`,
			errs:     []string{`proxy.listeners[0].on_failure: "open" requested but the agent does not permit fail-open`},
		},
		{
			name:          "fail-open permitted",
			listener:      `{"name":"lb","port":443,"backend":"app","allow":["b"],"on_failure":"open","max_staleness":"1h"}`,
			allowFailOpen: true,
			warnings:      []string{`proxy.listeners[0].on_failure: fail-open requested`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := ParseManifest(proxyManifest(`{"listeners":[` + tc.listener + `],"backends":[` + okBackend + `]}`))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			warnings, err := ValidateManifest(m, ValidateOptions{AllowFailOpen: tc.allowFailOpen})
			wantErrs(t, err, tc.errs)
			ws := strings.Join(warnings, "\n")
			for _, w := range tc.warnings {
				if !strings.Contains(ws, w) {
					t.Errorf("warnings lack %q:\n%s", w, ws)
				}
			}
		})
	}
}

func TestValidateProxyStanzaSettings(t *testing.T) {
	m, err := ParseManifest(proxyManifest(`{"listeners":[{"name":"web","port":443,"backend":"app"}],"backends":[` +
		`{"name":"app","servers":[{"name":"s1","address":"0.0.0.0:443"},{"name":"s2","address":"[::]:443"},` +
		`{"name":"s3","address":"does-not-resolve.invalid:443"}]}],` +
		`"timeouts":{"proxy_header":"0s"},"resolve_interval":"500ms"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = ValidateManifest(m, ValidateOptions{})
	wantErrs(t, err, []string{
		`proxy.backends[0].servers[0].address: invalid address "0.0.0.0:443": the unspecified address is not a server`,
		`proxy.backends[0].servers[1].address: invalid address "[::]:443"`,
		`proxy.timeouts.proxy_header: must be at least 1ms`,
		`proxy.resolve_interval: must be at least 1s`,
	})
	// DNS names are not resolved at validation time.
	if strings.Contains(err.Error(), "servers[2]") {
		t.Errorf("unresolvable name rejected: %v", err)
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
