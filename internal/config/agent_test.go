package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testKey = "aGjDPV9rXjSHAPoTtWr0m343wGam9rknFB0nDaTgFXE=" // a real ed25519 public key (an all-zero key is weak and refused)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadAgentConfigDefaults(t *testing.T) {
	cfg, err := LoadAgentConfig("", map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv/nfsync",
		"NFSYNC_PUBLIC_KEYS": "k1:" + testKey,
	}, AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	want := &AgentConfig{
		Environment: "prod",
		Mode:        ModeFilter,
		Backend:     BackendNftables,
		Source: SourceConfig{Type: SourceFile, URL: "/srv/nfsync", Manifest: "config.json",
			Timeout: &Duration{30 * time.Second}},
		Trigger: TriggerConfig{Type: TriggerPull, Interval: &Duration{60 * time.Second},
			JitterPercent: new(20)},
		Signing:                SigningConfig{PublicKeys: []PublicKey{{KeyID: "k1", PublicKey: testKey}}},
		DefaultInbound:         InboundDrop,
		StateDir:               "/var/lib/nfsync",
		TableName:              "nfsync",
		Listen:                 "127.0.0.1:9180",
		DriftCheckInterval:     &Duration{30 * time.Second},
		AllowlistShrinkPercent: new(50),
		Rollback: RollbackConfig{Window: &Duration{30 * time.Second}, CheckInterval: &Duration{5 * time.Second},
			CommandTimeout: &Duration{10 * time.Second}},
		Revocation: RevocationConfig{Enabled: new(true), Methods: []string{"rules", "conntrack", "sockets", "proxy"},
			MaxConntrackPercent: new(20)},
		Proxy: ProxyConfig{CheckTimeout: &Duration{10 * time.Second}, HandoffDir: "/run/nfsync/proxy",
			StatusDir: "/run/nfsync-proxy", MaxConnections: new(0), LogConnections: "all", LogRate: new(1000)},
		Log: LogConfig{Format: LogFormatText, Drops: DropLogConfig{NFLOGGroup: new(2710), RatePerSecond: new(5),
			Burst: new(10), MaxEventsPerSecond: new(50)}},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("got  %+v\nwant %+v", cfg, want)
	}
}

func TestLoadAgentConfigFile(t *testing.T) {
	cfg, err := LoadAgentConfig("testdata/agent_valid.json", nil, AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.Type != SourceHTTP || cfg.Trigger.Interval.Duration != 2*time.Minute || *cfg.Trigger.JitterPercent != 10 {
		t.Errorf("file values not used: %+v", cfg)
	}
	// Bare IP canonicalized to a /32.
	if got := cfg.SafeList[1].Sources; !reflect.DeepEqual(got, []string{"192.0.2.10/32"}) {
		t.Errorf("sources = %q", got)
	}
}

func TestLoadAgentConfigPrecedence(t *testing.T) {
	env := map[string]string{
		"NFSYNC_ENVIRONMENT":            "staging",
		"NFSYNC_SOURCE_URL":             "https://env.example.com",
		"NFSYNC_TRIGGER_JITTER_PERCENT": "5",
		"NFSYNC_LISTEN":                 "0.0.0.0:9180",
		"NFSYNC_ALLOW_FAIL_OPEN":        "true",
		"NFSYNC_TABLE_NAME":             "",
	}
	flags := AgentFlags{
		SourceURL:       "https://flag.example.com",
		TriggerInterval: new(5 * time.Minute),
		AllowFailOpen:   new(false),
	}
	cfg, err := LoadAgentConfig("testdata/agent_valid.json", env, flags)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"environment (env over file)", cfg.Environment, "staging"},
		{"source.url (flag over env over file)", cfg.Source.URL, "https://flag.example.com"},
		{"source.type (file)", cfg.Source.Type, SourceHTTP},
		{"trigger.interval (flag over file)", cfg.Trigger.Interval.Duration, 5 * time.Minute},
		{"trigger.jitter_percent (env over file)", *cfg.Trigger.JitterPercent, 5},
		{"listen (env over default)", cfg.Listen, "0.0.0.0:9180"},
		{"allow_fail_open (flag false over env true)", cfg.AllowFailOpen, false},
		{"table_name (empty env is unset)", cfg.TableName, "nfsync"},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestLoadAgentConfigSafeListMerge(t *testing.T) {
	path := writeFile(t, `{
	  "environment": "prod",
	  "source": {"url": "/srv"},
	  "signing": {"public_keys": [{"key_id": "k", "public_key": "`+testKey+`"}]},
	  "safe_list": [
	    {"name": "ssh", "proto": "tcp", "ports": [22], "sources": ["10.0.0.0/8"]},
	    {"name": "health", "proto": "tcp", "ports": ["8080-8081"], "sources": ["192.0.2.1"]}
	  ]
	}`)

	t.Run("union across layers", func(t *testing.T) {
		cfg, err := LoadAgentConfig(path,
			map[string]string{"NFSYNC_SAFE_LIST": "vpn:udp:51820:198.51.100.0/24; ssh:tcp:22:10.0.0.0/8"},
			AgentFlags{SafeList: []string{"mgmt:::2001:db8::1,203.0.113.0/24"}})
		if err != nil {
			t.Fatal(err)
		}
		want := []SafeEntry{
			{Name: "ssh", Proto: "tcp", Ports: []PortRange{{22, 22}}, Sources: []string{"10.0.0.0/8"}},
			{Name: "health", Proto: "tcp", Ports: []PortRange{{8080, 8081}}, Sources: []string{"192.0.2.1/32"}},
			{Name: "vpn", Proto: "udp", Ports: []PortRange{{51820, 51820}}, Sources: []string{"198.51.100.0/24"}},
			{Name: "mgmt", Sources: []string{"2001:db8::1/128", "203.0.113.0/24"}},
		}
		if !reflect.DeepEqual(cfg.SafeList, want) {
			t.Errorf("got  %+v\nwant %+v", cfg.SafeList, want)
		}
	})

	t.Run("same name different content is an error", func(t *testing.T) {
		_, err := LoadAgentConfig(path, map[string]string{"NFSYNC_SAFE_LIST": "ssh:tcp:22:0.0.0.0/0"}, AgentFlags{})
		wantErrs(t, err, []string{`env NFSYNC_SAFE_LIST[0]: safe-list entry "ssh" conflicts with the entry of the same name at ` + path + `: safe_list[0]`})
	})

	t.Run("layers cannot remove entries", func(t *testing.T) {
		cfg, err := LoadAgentConfig(path, nil, AgentFlags{SafeList: []string{""}})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.SafeList) != 2 {
			t.Errorf("safe list = %+v", cfg.SafeList)
		}
	})
}

func TestLoadAgentConfigErrors(t *testing.T) {
	base := map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv",
		"NFSYNC_PUBLIC_KEYS": "k:" + testKey,
	}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	tests := []struct {
		name     string
		file     string // file content; "" for no file
		env      map[string]string
		flags    AgentFlags
		want     []string
		sentinel error
	}{
		{
			name: "unknown fields in file",
			file: string(readTestdata(t, "agent_unknown.json")),
			want: []string{
				`source.timout: unknown field (did you mean "timeout"?)`,
				`signing.public_keys[0].algo: unknown field`,
				`safe_lists: unknown field (did you mean "safe_list"?)`,
			},
			sentinel: ErrUnknownField,
		},
		{
			name: "nothing configured",
			env:  map[string]string{},
			want: []string{
				"environment: must not be empty",
				"source.type: must be set",
				"source.url: must not be empty",
				"signing.public_keys: at least one trusted ed25519 public key is required",
			},
		},
		{
			name: "bad keys",
			env:  with("NFSYNC_PUBLIC_KEYS", "a:"+testKey+",a:AAAA,b:!!!,nocolon"),
			want: []string{
				"env NFSYNC_PUBLIC_KEYS[3]: public key must be \"key_id:base64\"",
			},
		},
		{
			name:  "bad key values",
			env:   base,
			flags: AgentFlags{PublicKeys: []string{"a:" + testKey, "a:AAAA", "b:!!!"}},
			want: []string{
				`signing.public_keys[1].key_id: duplicate key_id "a"`,
				"signing.public_keys[1].public_key: ed25519 public key must be 32 bytes, got 3",
				"signing.public_keys[2].public_key: not valid base64",
			},
		},
		{
			name: "safe list sources",
			env:  with("NFSYNC_SAFE_LIST", "ssh:tcp:22:10.0.0.1/8,banana,fe80::1%eth0; Bad:sctp::1.2.3.4; empty:tcp:22:"),
			want: []string{
				`env NFSYNC_SAFE_LIST[0].sources[0]: CIDR "10.0.0.1/8" has host bits set; did you mean 10.0.0.0/8?`,
				`env NFSYNC_SAFE_LIST[0].sources[1]: invalid IP or CIDR "banana"`,
				`env NFSYNC_SAFE_LIST[0].sources[2]: invalid IP "fe80::1%eth0": zones are not allowed`,
				`env NFSYNC_SAFE_LIST[1].name: invalid name "Bad"`,
				`env NFSYNC_SAFE_LIST[1].proto: invalid proto "sctp"`,
				`env NFSYNC_SAFE_LIST[2].sources: at least one source IP or CIDR is required`,
			},
		},
		{
			name: "safe list spec syntax",
			env:  with("NFSYNC_SAFE_LIST", "ssh:tcp:22"),
			want: []string{`env NFSYNC_SAFE_LIST: entry 0 "ssh:tcp:22": want name:proto:ports:sources`},
		},
		{
			name: "bad env scalars",
			env:  with("NFSYNC_TRIGGER_INTERVAL", "soon", "NFSYNC_ALLOW_FAIL_OPEN", "yes please", "NFSYNC_ALLOWLIST_SHRINK_PERCENT", "half"),
			want: []string{
				`env NFSYNC_TRIGGER_INTERVAL: invalid duration "soon"`,
				`env NFSYNC_ALLOW_FAIL_OPEN: invalid boolean "yes please"`,
				`env NFSYNC_ALLOWLIST_SHRINK_PERCENT: invalid integer "half"`,
			},
		},
		{
			name: "bad values",
			env: with("NFSYNC_TABLE_NAME", "filter-Table", "NFSYNC_DEFAULT_INBOUND", "reject", "NFSYNC_STATE_DIR", "state",
				"NFSYNC_LISTEN", "9180", "NFSYNC_TRIGGER_JITTER_PERCENT", "150", "NFSYNC_ALLOWLIST_SHRINK_PERCENT", "-1",
				"NFSYNC_SOURCE_TYPE", "ftp", "NFSYNC_SOURCE_MANIFEST", "../x.json", "NFSYNC_MODE", "router"),
			want: []string{
				`table_name: invalid table name "filter-Table"`,
				`default_inbound: invalid value "reject"`,
				`state_dir: must be an absolute path`,
				`listen: must be host:port`,
				`trigger.jitter_percent: must be 0-100, got 150`,
				`allowlist_shrink_percent: must be 0-100`,
				`source.type: invalid source type "ftp"`,
				`source.manifest: must be a plain file name`,
				`mode: invalid mode "router"`,
			},
		},
		{
			name: "removed HAProxy settings in the environment",
			env: with("NFSYNC_MODE", "proxy", "NFSYNC_PROXY_CONFIG_DIR", "/etc/haproxy/nfsync",
				"NFSYNC_PROXY_RELOAD_COMMAND", "systemctl reload haproxy", "NFSYNC_PROXY_HAPROXY_BIN", "haproxy"),
			want: []string{
				`env NFSYNC_PROXY_HAPROXY_BIN: removed: HAProxy is no longer used`,
				`env NFSYNC_PROXY_RELOAD_COMMAND: removed: HAProxy is no longer used`,
				`env NFSYNC_PROXY_CONFIG_DIR: removed: HAProxy is no longer used`,
			},
			sentinel: ErrRemoved,
		},
		{
			name: "bad proxy settings",
			env: with("NFSYNC_MODE", "proxy", "NFSYNC_PROXY_HANDOFF_DIR", "run/nfsync/proxy",
				"NFSYNC_PROXY_MAX_CONNECTIONS", "many", "NFSYNC_PROXY_CHECK_TIMEOUT", "0s"),
			want: []string{
				`env NFSYNC_PROXY_MAX_CONNECTIONS: invalid integer "many"`,
			},
		},
		{
			name: "bad proxy settings from flags",
			env:  with("NFSYNC_MODE", "proxy"),
			flags: AgentFlags{ProxyHandoffDir: "/", ProxyStatusDir: "relative", ProxyCheckTimeout: new(time.Duration(0)),
				ProxyMaxConnections: new(-1), ProxyLogConnections: "some", ProxyLogRate: new(0)},
			want: []string{
				`proxy.handoff_dir: must be an absolute path other than /, got "/"`,
				`proxy.status_dir: must be an absolute path other than /, got "relative"`,
				`proxy.check_timeout: must be positive`,
				`proxy.max_connections: must not be negative (0: automatic), got -1`,
				`proxy.log_connections: invalid value "some": must be "all", "denied" or "none"`,
				`proxy.log_rate: must be at least 1, got 0`,
			},
		},
		{
			name:  "proxy dirs must differ",
			env:   with("NFSYNC_MODE", "proxy"),
			flags: AgentFlags{ProxyHandoffDir: "/run/x", ProxyStatusDir: "/run/x/"},
			want:  []string{`proxy.status_dir: must differ from proxy.handoff_dir`},
		},
		{name: "iptables backend", env: with("NFSYNC_BACKEND", "iptables"), want: []string{`backend: "iptables" is not yet implemented`}, sentinel: ErrNotImplemented},
		{name: "watch trigger on a file source", flags: AgentFlags{TriggerType: "watch"}, env: base, want: []string{`trigger.type: "watch" needs a source that supports blocking queries (source.type "consul"), not "file"; use "pull"`}},
		{name: "consul source with a path", env: with("NFSYNC_SOURCE_TYPE", "consul"), want: []string{`source.url: URL "/srv" must start with consul:// or consul+https://`}},
		{
			name: "bad consul settings",
			env: with("NFSYNC_SOURCE_URL", "consul://consul:8500/a//b/", "NFSYNC_SOURCE_CONSUL_CA_FILE", "/etc/ca.pem",
				"NFSYNC_SOURCE_CONSUL_DATACENTER", "dc 1"),
			flags: AgentFlags{TriggerInterval: new(time.Duration(0)), TriggerType: "watch"},
			want: []string{
				`source.url: URL "consul://consul:8500/a//b/": invalid key prefix "/a//b/"`,
				`source.consul.ca_file: needs an HTTPS source URL`,
				`source.consul.datacenter: invalid datacenter name "dc 1"`,
				`trigger.interval: must be positive for the watch trigger`,
			},
		},
		{name: "consul settings on an http source", env: with("NFSYNC_SOURCE_URL", "https://x/", "NFSYNC_SOURCE_CONSUL_TOKEN_FILE", "/t"), want: []string{`source.consul: only valid for source.type "consul"`}},
		{
			name: "bad s3 settings",
			env: with("NFSYNC_SOURCE_URL", "s3://Bad_Bucket/x", "NFSYNC_SOURCE_REGION", "EU West",
				"NFSYNC_SOURCE_ENDPOINT", "minio:9000"),
			want: []string{
				`source.url: URL "s3://Bad_Bucket/x": invalid bucket name`,
				`source.region: invalid region "EU West"`,
				`source.endpoint: URL "minio:9000" must be http or https`,
			},
		},
		{name: "s3 prefix traversal", env: with("NFSYNC_SOURCE_URL", "s3://bucket/a/../b"), want: []string{`source.url: URL "s3://bucket/a/../b": invalid key prefix`}},
		{
			name: "s3 settings on file source",
			env:  with("NFSYNC_SOURCE_REGION", "eu-west-1", "NFSYNC_SOURCE_PATH_STYLE", "true"),
			want: []string{`source.region: only valid for source.type "s3"`, `source.path_style: only valid for source.type "s3"`},
		},
		{name: "bad http url", env: with("NFSYNC_SOURCE_TYPE", "http", "NFSYNC_SOURCE_URL", "https:///x?y=1"), want: []string{`source.url: URL "https:///x?y=1" has no host`}},
		{name: "negative flag duration", env: base, flags: AgentFlags{TriggerInterval: new(-time.Second)}, want: []string{"flag --interval: duration must not be negative"}},
		{
			name: "bad rollback settings",
			file: `{"rollback": {"check_interval": "0s", "command_timeout": "0s", "command": [], "windw": "1s"}}`,
			env:  base,
			want: []string{`rollback.windw: unknown field (did you mean "window"?)`},
		},
		{
			name: "bad rollback values",
			file: `{"rollback": {"check_interval": "0s", "command_timeout": "0s", "command": [""]}}`,
			env:  with("NFSYNC_ROLLBACK_WINDOW", "-1s"),
			want: []string{`env NFSYNC_ROLLBACK_WINDOW: invalid duration "-1s"`},
		},
		{
			name: "bad rollback values after merge",
			file: `{"rollback": {"check_interval": "0s", "command_timeout": "0s", "command": [""]}}`,
			env:  base,
			want: []string{
				"rollback.check_interval: must be positive",
				"rollback.command_timeout: must be positive",
				"rollback.command: must be a non-empty argv list",
			},
		},
		{name: "bad rollback command env", env: with("NFSYNC_ROLLBACK_COMMAND", `["/bin/x", 1]`), want: []string{"env NFSYNC_ROLLBACK_COMMAND: invalid JSON argv list"}},
		{
			name: "file syntax error",
			file: "{\n \"environment\": \"prod\",,\n}",
			want: []string{"agent.json: line 2, column"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := ""
			if tc.file != "" {
				path = writeFile(t, tc.file)
			}
			cfg, err := LoadAgentConfig(path, tc.env, tc.flags)
			if cfg != nil {
				t.Error("expected nil config on error")
			}
			wantErrs(t, err, tc.want)
			if tc.sentinel != nil && !errors.Is(err, tc.sentinel) {
				t.Errorf("errors.Is(err, %v) = false", tc.sentinel)
			}
		})
	}
}

func TestLoadAgentConfigPartialFile(t *testing.T) {
	// A file may omit environment, source.url and signing when other
	// layers supply them.
	cfg, err := LoadAgentConfig("testdata/agent_partial.json", map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv",
		"NFSYNC_PUBLIC_KEYS": "k:" + testKey,
	}, AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source.Type != SourceFile || len(cfg.SafeList) != 1 {
		t.Errorf("unexpected: %+v", cfg)
	}
	// But a safe-list entry in the file must be complete.
	path := writeFile(t, `{"safe_list":[{"name":"ssh"}]}`)
	_, err = LoadAgentConfig(path, nil, AgentFlags{})
	wantErrs(t, err, []string{path + ": safe_list[0].sources: required field missing"})
}

func TestLoadAgentConfigMissingFile(t *testing.T) {
	_, err := LoadAgentConfig(filepath.Join(t.TempDir(), "nope.json"), nil, AgentFlags{})
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestParseSafeListSpec(t *testing.T) {
	got, err := ParseSafeListSpec(" ssh : tcp : 22,2222-2223 : 10.0.0.0/8 , 2001:db8::/32 ;; all:::0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	want := []SafeEntry{
		{Name: "ssh", Proto: "tcp", Ports: []PortRange{{22, 22}, {2222, 2223}}, Sources: []string{"10.0.0.0/8", "2001:db8::/32"}},
		{Name: "all", Sources: []string{"0.0.0.0/0"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if _, err := ParseSafeListSpec("x:tcp:0:1.2.3.4"); err == nil || !strings.Contains(err.Error(), `invalid port "0"`) {
		t.Errorf("err = %v", err)
	}
}

func TestLoadAgentConfigS3(t *testing.T) {
	cfg, err := LoadAgentConfig("", map[string]string{
		"NFSYNC_ENVIRONMENT":       "prod",
		"NFSYNC_SOURCE_URL":        "s3://nfsync-config/prod/",
		"NFSYNC_SOURCE_ENDPOINT":   "https://acct.r2.cloudflarestorage.com",
		"NFSYNC_SOURCE_REGION":     "auto",
		"NFSYNC_SOURCE_PATH_STYLE": "true",
		"NFSYNC_PUBLIC_KEYS":       "k:" + testKey,
	}, AgentFlags{SourceProfile: "nfsync"})
	if err != nil {
		t.Fatal(err)
	}
	want := SourceConfig{Type: SourceS3, URL: "s3://nfsync-config/prod/", Manifest: "config.json",
		Timeout: &Duration{DefaultSourceTimeout}, Region: "auto",
		Endpoint: "https://acct.r2.cloudflarestorage.com", PathStyle: true, Profile: "nfsync"}
	if !reflect.DeepEqual(cfg.Source, want) {
		t.Errorf("source = %+v, want %+v", cfg.Source, want)
	}
}

func TestParseS3URL(t *testing.T) {
	for _, tc := range []struct{ in, bucket, prefix string }{
		{"s3://bucket", "bucket", ""},
		{"s3://bucket/", "bucket", ""},
		{"s3://bucket/prod", "bucket", "prod/"},
		{"s3://my.bucket-1/a/b/", "my.bucket-1", "a/b/"},
	} {
		b, p, err := ParseS3URL(tc.in)
		if err != nil || b != tc.bucket || p != tc.prefix {
			t.Errorf("ParseS3URL(%q) = %q, %q, %v", tc.in, b, p, err)
		}
	}
	for _, bad := range []string{"http://bucket/x", "s3://", "s3://ab", "s3://UPPER", "s3://b..b/x", "s3://bucket//x",
		"s3://bucket/./x", "s3://bucket/x?y", "s3://bucket:9000/x", "s3://u@bucket/x", "s3:bucket"} {
		if _, _, err := ParseS3URL(bad); err == nil {
			t.Errorf("ParseS3URL(%q) accepted", bad)
		}
	}
}

func TestLoadAgentConfigConsul(t *testing.T) {
	cfg, err := LoadAgentConfig("", map[string]string{
		"NFSYNC_ENVIRONMENT":              "prod",
		"NFSYNC_SOURCE_URL":               "consul+https://consul.service:8501/nfsync/prod/",
		"NFSYNC_SOURCE_CONSUL_TOKEN_FILE": "/etc/nfsync/consul-token",
		"NFSYNC_TRIGGER_TYPE":             "watch",
		"NFSYNC_PUBLIC_KEYS":              "k:" + testKey,
	}, AgentFlags{SourceConsulCAFile: "/etc/ssl/consul-ca.pem", SourceConsulDatacenter: "dc1"})
	if err != nil {
		t.Fatal(err)
	}
	want := SourceConfig{Type: SourceConsul, URL: "consul+https://consul.service:8501/nfsync/prod/", Manifest: "config.json",
		Timeout: &Duration{DefaultSourceTimeout},
		Consul:  ConsulSourceConfig{TokenFile: "/etc/nfsync/consul-token", CAFile: "/etc/ssl/consul-ca.pem", Datacenter: "dc1"}}
	if !reflect.DeepEqual(cfg.Source, want) {
		t.Errorf("source = %+v, want %+v", cfg.Source, want)
	}
	if cfg.Trigger.Type != TriggerWatch || cfg.Trigger.Interval.Duration != DefaultWatchInterval {
		t.Errorf("trigger = %s %v, want watch %v", cfg.Trigger.Type, cfg.Trigger.Interval, DefaultWatchInterval)
	}
}

func TestParseConsulURL(t *testing.T) {
	for _, tc := range []struct{ in, base, prefix string }{
		{"consul://127.0.0.1", "http://127.0.0.1:8500", ""},
		{"consul://consul:8500/", "http://consul:8500", ""},
		{"consul://consul/nfsync/prod", "http://consul:8500", "nfsync/prod/"},
		{"consul+https://consul.service/nfsync/prod/", "https://consul.service:8501", "nfsync/prod/"},
		{"CONSUL+HTTPS://c:443/a/", "https://c:443", "a/"},
		{"consul://[::1]:8500/a/", "http://[::1]:8500", "a/"},
	} {
		b, p, err := ParseConsulURL(tc.in)
		if err != nil || b != tc.base || p != tc.prefix {
			t.Errorf("ParseConsulURL(%q) = %q, %q, %v", tc.in, b, p, err)
		}
	}
	for _, bad := range []string{"http://consul/x", "consul://", "consul:///x", "consul://c//x", "consul://c/./x",
		"consul://c/x?dc=1", "consul://c:0/x", "consul://c:99999/x", "consul://u:p@c/x", "consul:c"} {
		if _, _, err := ParseConsulURL(bad); err == nil {
			t.Errorf("ParseConsulURL(%q) accepted", bad)
		}
	}
}

func TestLoadAgentConfigRollback(t *testing.T) {
	base := map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv",
		"NFSYNC_PUBLIC_KEYS": "k:" + testKey,
	}
	path := writeFile(t, `{"rollback": {"window": "0s", "check_interval": "1s", "command": ["/bin/true", "a b"]}}`)
	cfg, err := LoadAgentConfig(path, base, AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Rollback
	if r.Window.Duration != 0 || r.CheckInterval.Duration != time.Second || r.CommandTimeout.Duration != 10*time.Second ||
		!reflect.DeepEqual(r.Command, []string{"/bin/true", "a b"}) {
		t.Fatalf("file rollback = %+v", r)
	}
	for spec, want := range map[string][]string{
		`["/usr/bin/curl", "-fsS", "http://x/a b"]`: {"/usr/bin/curl", "-fsS", "http://x/a b"},
		"  /bin/check --fast ":                      {"/bin/check", "--fast"},
	} {
		env := map[string]string{"NFSYNC_ROLLBACK_COMMAND": spec, "NFSYNC_ROLLBACK_WINDOW": "2s"}
		for k, v := range base {
			env[k] = v
		}
		cfg, err := LoadAgentConfig(path, env, AgentFlags{})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(cfg.Rollback.Command, want) || cfg.Rollback.Window.Duration != 2*time.Second {
			t.Errorf("env %q: rollback = %+v", spec, cfg.Rollback)
		}
	}
}

func TestLoadAgentConfigRevocation(t *testing.T) {
	base := map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv/nfsync",
		"NFSYNC_PUBLIC_KEYS": "k1:" + testKey,
	}
	env := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cfg, err := LoadAgentConfig("", env("NFSYNC_REVOCATION_ENABLED", "false",
		"NFSYNC_REVOCATION_METHODS", "rules, conntrack", "NFSYNC_REVOCATION_MAX_CONNTRACK_PERCENT", "5"), AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	rv := cfg.Revocation
	if *rv.Enabled || !reflect.DeepEqual(rv.Methods, []string{"rules", "conntrack"}) || *rv.MaxConntrackPercent != 5 {
		t.Errorf("revocation %+v", rv)
	}
	for _, bad := range [][]string{
		{"NFSYNC_REVOCATION_METHODS", "rules,ss"},
		{"NFSYNC_REVOCATION_METHODS", "rules,rules"},
		{"NFSYNC_REVOCATION_MAX_CONNTRACK_PERCENT", "101"},
		{"NFSYNC_REVOCATION_ENABLED", "maybe"},
	} {
		_, err := LoadAgentConfig("", env(bad...), AgentFlags{})
		if err == nil || !strings.Contains(err.Error(), "revocation") && !strings.Contains(err.Error(), "REVOCATION") {
			t.Errorf("%v: err %v", bad, err)
		}
	}
}

// An all-zero (small-order) public key is refused at config validation:
// anyone could forge signatures for it.
func TestWeakPublicKeyRefused(t *testing.T) {
	_, err := DecodePublicKey(PublicKey{KeyID: "k", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	if err == nil || !strings.Contains(err.Error(), "weak key") {
		t.Fatalf("err = %v, want weak key", err)
	}
}

func TestLoadAgentConfigLog(t *testing.T) {
	base := map[string]string{
		"NFSYNC_ENVIRONMENT": "prod",
		"NFSYNC_SOURCE_URL":  "/srv",
		"NFSYNC_PUBLIC_KEYS": "k:" + testKey,
	}
	// Defaults.
	cfg, err := LoadAgentConfig(writeFile(t, `{}`), base, AgentFlags{})
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Log.Drops
	if cfg.Log.Format != LogFormatText || d.Enabled || *d.NFLOGGroup != 2710 || *d.RatePerSecond != 5 ||
		*d.Burst != 10 || *d.MaxEventsPerSecond != 50 || d.DefaultInbound {
		t.Fatalf("defaults: %+v %+v", cfg.Log, d)
	}
	// File, env and flags (flags win).
	path := writeFile(t, `{"log": {"format": "json", "drops": {"enabled": true, "nflog_group": 7, "burst": 3}}}`)
	env := map[string]string{"NFSYNC_LOG_DROPS_RATE_PER_SECOND": "9", "NFSYNC_LOG_DROPS_DEFAULT_INBOUND": "true"}
	for k, v := range base {
		env[k] = v
	}
	cfg, err = LoadAgentConfig(path, env, AgentFlags{LogDropsMaxEvents: new(11), LogDropsNFLOGGroup: new(8)})
	if err != nil {
		t.Fatal(err)
	}
	d = cfg.Log.Drops
	if cfg.Log.Format != LogFormatJSON || !d.Enabled || *d.NFLOGGroup != 8 || *d.RatePerSecond != 9 ||
		*d.Burst != 3 || *d.MaxEventsPerSecond != 11 || !d.DefaultInbound {
		t.Fatalf("merged: %+v %+v", cfg.Log, d)
	}
	// Invalid values.
	_, err = LoadAgentConfig(writeFile(t, `{"log": {"format": "xml", "drops": {"nflog_group": 70000, "rate_per_second": 0, "burst": 0, "max_events_per_second": 0}}}`), base, AgentFlags{})
	for _, want := range []string{"log.format", "log.drops.nflog_group", "log.drops.rate_per_second", "log.drops.burst", "log.drops.max_events_per_second"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not mention %s", err, want)
		}
	}
}
