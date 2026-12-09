package handoff

import (
	"bytes"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

var update = flag.Bool("update", false, "rewrite golden files in testdata/")

var expiry = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)

func sample() *Config {
	return &Config{
		Format:          Format,
		ManifestVersion: 143,
		ManifestSHA256:  strings.Repeat("ab", 32),
		Local:           Local{AllowFailOpen: false, Revocation: true, LogConnections: LogAll, LogRate: 1000},
		Proxy: Proxy{
			Listeners: []Listener{
				{Name: "partner-api", Address: "0.0.0.0", Port: 443, Backend: "api", AcceptProxy: true,
					Allow: []string{"partners"}, Deny: []string{"abuse"}, MaxStaleness: Duration(time.Hour),
					OnFailure: config.FailClosedNew, DropEstablished: true, MaxKills: 100},
				{Name: "db", Address: "::", Port: 5432, Backend: "pg", OnFailure: config.FailClosed},
			},
			Backends: []Backend{
				{Name: "api", Balance: config.BalanceRoundRobin, SendProxyV2: true,
					Servers:     []Server{{Name: "api-1", Address: "10.0.1.10:443"}, {Name: "api-2", Address: "api-2.internal:443"}},
					HealthCheck: HealthCheck{Enabled: true, Interval: Duration(2 * time.Second), Fall: 3, Rise: 2}},
				{Name: "pg", Balance: config.BalanceLeastConn,
					Servers:     []Server{{Name: "pg-1", Address: "[2001:db8::5]:5432"}},
					HealthCheck: HealthCheck{Enabled: false, Interval: Duration(2 * time.Second), Fall: 3, Rise: 2}},
			},
			Timeouts: Timeouts{Connect: Duration(5 * time.Second), Client: Duration(10 * time.Minute),
				Server: Duration(10 * time.Minute), ProxyHeader: Duration(3 * time.Second)},
			ResolveInterval: Duration(30 * time.Second),
		},
		Lists: map[string]List{
			"partners": ListFrom(lists.Normalize([]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("198.51.100.0/24")})),
			"abuse": ListFrom(lists.NormalizeEntries([]lists.Entry{
				{Prefix: netip.MustParsePrefix("203.0.113.9/32"), Expires: expiry},
				{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
			})),
		},
	}
}

func TestEncodeGoldenAndDeterministic(t *testing.T) {
	b, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "config.json")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if !bytes.Equal(b, want) {
		t.Fatalf("encoding changed:\n%s\nwant\n%s", b, want)
	}
	// Map iteration order, unsorted input and non-UTC times must not
	// change the bytes.
	c := sample()
	l := c.Lists["abuse"]
	l.Entries[0], l.Entries[1] = l.Entries[1], l.Entries[0]
	for i := range l.Entries {
		if l.Entries[i].Expires != nil {
			local := l.Entries[i].Expires.In(time.FixedZone("x", 3600))
			l.Entries[i].Expires = &local
		}
	}
	for i := 0; i < 20; i++ {
		b2, err := Encode(c)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, b2) {
			t.Fatalf("non-deterministic encoding:\n%s\n%s", b, b2)
		}
	}
	// Encode must not modify its input.
	if c.Lists["abuse"].Entries[0].Expires == nil && c.Lists["abuse"].Entries[1].Expires == nil {
		t.Fatal("input lost expiry")
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	b, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, b2) {
		t.Fatal("decode/encode is not the identity")
	}
	got := c.Lists["abuse"].Lists()
	want := lists.NormalizeEntries([]lists.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.9/32"), Expires: expiry},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24")},
	})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("list round trip: %+v, want %+v", got, want)
	}
	if !c.Proxy.Listeners[0].Filtered() || c.Proxy.Listeners[1].Filtered() {
		t.Fatal("Filtered")
	}
}

func TestDecodeRejects(t *testing.T) {
	enc := func(f func(c *Config)) []byte {
		c := sample()
		f(c)
		b, err := Encode(c)
		if err == nil {
			return b
		}
		return nil
	}
	valid, _ := Encode(sample())
	for _, tc := range []struct {
		name string
		mut  func(c *Config)
		want string
	}{
		{"format", func(c *Config) { c.Format = 2 }, "format"},
		{"sha", func(c *Config) { c.ManifestSHA256 = "x" }, "manifest_sha256"},
		{"log level", func(c *Config) { c.Local.LogConnections = "some" }, "log_connections"},
		{"log rate", func(c *Config) { c.Local.LogRate = 0 }, "log_rate"},
		{"timeout", func(c *Config) { c.Proxy.Timeouts.ProxyHeader = 0 }, "proxy_header"},
		{"resolve", func(c *Config) { c.Proxy.ResolveInterval = Duration(time.Millisecond) }, "resolve_interval"},
		{"dup backend", func(c *Config) { c.Proxy.Backends[1].Name = "api" }, "duplicate backend"},
		{"balance", func(c *Config) { c.Proxy.Backends[0].Balance = "random" }, "balance"},
		{"no servers", func(c *Config) { c.Proxy.Backends[0].Servers = nil }, "at least one server"},
		{"dup server", func(c *Config) { c.Proxy.Backends[0].Servers[1].Name = "api-1" }, "duplicate server"},
		{"server addr", func(c *Config) { c.Proxy.Backends[0].Servers[0].Address = "10.0.1.10" }, "host:port"},
		{"server port", func(c *Config) { c.Proxy.Backends[0].Servers[0].Address = "10.0.1.10:0443" }, "port"},
		{"server host", func(c *Config) { c.Proxy.Backends[0].Servers[0].Address = "bad_host:443" }, "DNS name"},
		{"server any", func(c *Config) { c.Proxy.Backends[0].Servers[0].Address = "0.0.0.0:443" }, "usable"},
		{"health", func(c *Config) { c.Proxy.Backends[0].HealthCheck.Rise = 0 }, "health_check"},
		{"dup listener", func(c *Config) { c.Proxy.Listeners[1].Name = "partner-api" }, "duplicate listener"},
		{"addr", func(c *Config) { c.Proxy.Listeners[0].Address = "" }, "address"},
		{"port", func(c *Config) { c.Proxy.Listeners[0].Port = 70000 }, "port"},
		{"same bind", func(c *Config) { c.Proxy.Listeners[1].Address = "0.0.0.0"; c.Proxy.Listeners[1].Port = 443 }, "also used"},
		{"backend ref", func(c *Config) { c.Proxy.Listeners[0].Backend = "nope" }, "unknown backend"},
		{"list ref", func(c *Config) { c.Proxy.Listeners[0].Deny = []string{"nope"} }, "unknown list"},
		{"on_failure", func(c *Config) { c.Proxy.Listeners[0].OnFailure = "" }, "on_failure"},
		{"staleness unfiltered", func(c *Config) { c.Proxy.Listeners[1].MaxStaleness = Duration(time.Hour) }, "max_staleness"},
		{"list name", func(c *Config) { c.Lists["Bad"] = List{} }, "valid name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sample()
			tc.mut(c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want error containing %q", err, tc.want)
			}
			if b := enc(tc.mut); b != nil {
				t.Fatal("Encode accepted an invalid config")
			}
		})
	}
	// Raw documents that Encode cannot produce.
	for _, tc := range []struct{ name, doc, want string }{
		{"unknown field", strings.Replace(string(valid), `"format":1`, `"format":1,"extra":true`, 1), "unknown field"},
		{"trailing", string(valid) + "{}", "trailing"},
		{"unsorted", strings.Replace(string(valid), `{"p":"192.0.2.0/24"},{"p":"203.0.113.9/32"`, `{"p":"203.0.113.9/32"},{"p":"192.0.2.0/24"`, 1), "sorted"},
		{"unmasked", strings.Replace(string(valid), `"192.0.2.0/24"`, `"192.0.2.1/24"`, 1), "canonical"},
		{"mapped", strings.Replace(string(valid), `"192.0.2.0/24"`, `"::ffff:192.0.2.0/120"`, 1), "canonical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.doc == string(valid) {
				t.Fatal("replacement did not apply")
			}
			if _, err := Decode([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Decode = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestFreshness(t *testing.T) {
	ref := time.Date(2026, 12, 9, 10, 0, 0, 0, time.FixedZone("x", -3600))
	b, err := EncodeFreshness(Freshness{StalenessReference: ref, WrittenAt: ref.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFreshness(b)
	if err != nil {
		t.Fatal(err)
	}
	if !f.StalenessReference.Equal(ref) {
		t.Fatalf("got %v", f.StalenessReference)
	}
	if _, err := DecodeFreshness([]byte(`{"written_at":"2026-12-09T10:00:00Z"}`)); err == nil {
		t.Fatal("missing reference accepted")
	}
}

func TestStatusUntrusted(t *testing.T) {
	s := Status{PID: 42, Version: "0.3.0\x1b[31m", ConfigHash: Hash([]byte("x")), Result: ResultRejected,
		Error: strings.Repeat("é", 400), Listeners: []ListenerStatus{{Name: "db", Bound: false, Error: "bind: address in use\n"}}}
	b, err := EncodeStatus(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(got.Version+got.Listeners[0].Error, "\x1b\n") {
		t.Fatalf("control characters kept: %q %q", got.Version, got.Listeners[0].Error)
	}
	if len(got.Error) > MaxStatusText+3 || !strings.HasSuffix(got.Error, "...") || !strings.HasPrefix(got.Error, "é") {
		t.Fatalf("error not capped cleanly: %d bytes", len(got.Error))
	}
	for _, doc := range []string{
		`{"pid":1,"version":"","started_at":"0001-01-01T00:00:00Z","heartbeat_at":"0001-01-01T00:00:00Z","config_hash":"","result":"maybe"}`,
		`{"pid":1,"version":"","started_at":"0001-01-01T00:00:00Z","heartbeat_at":"0001-01-01T00:00:00Z","config_hash":"abc","result":""}`,
		`{"pid":1,"nope":1}`,
		strings.Repeat(" ", MaxStatusSize+1),
	} {
		if _, err := DecodeStatus([]byte(doc)); err == nil {
			t.Fatalf("accepted %.60q", doc)
		}
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	b, err := Encode(sample())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(dir, ConfigFile, b, 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
	// Reading without the ownership requirement works; with it, a file
	// owned by a non-root test user is refused.
	got, info, err := readFile(dir, ConfigFile, readOpts{max: MaxConfigSize})
	if err != nil || !bytes.Equal(got, b) || info.Size != int64(len(b)) {
		t.Fatalf("readFile: %v", err)
	}
	if os.Geteuid() != 0 {
		if _, _, _, err := ReadConfig(dir); err == nil {
			t.Fatal("ReadConfig accepted a directory or file not owned by root")
		}
	}
	if _, _, err := readFile(dir, ConfigFile, readOpts{max: 10}); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("size limit: %v", err)
	}
	// Symlinks and non-regular files are refused.
	if err := os.Symlink(filepath.Join(dir, ConfigFile), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFile(dir, "link", readOpts{max: MaxConfigSize}); err == nil {
		t.Fatal("followed a symlink")
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readFile(dir, "sub", readOpts{max: MaxConfigSize}); err == nil {
		t.Fatal("read a directory")
	}
	st, err := Stat(dir, ConfigFile)
	if err != nil || st != info {
		t.Fatalf("Stat %+v vs %+v: %v", st, info, err)
	}
	// A rewrite changes the inode, so polling sees it even with equal size.
	if err := WriteFile(dir, ConfigFile, b, 0o640); err != nil {
		t.Fatal(err)
	}
	if st2, _ := Stat(dir, ConfigFile); st2 == st {
		t.Fatal("rewrite not visible to Stat")
	}
	// Status round trip through files.
	sb, _ := EncodeStatus(Status{PID: 7, Result: ResultApplied, ConfigHash: Hash(b)})
	if err := WriteFile(dir, StatusFile, sb, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := ReadStatus(dir)
	if err != nil || s.PID != 7 || s.ConfigHash != Hash(b) {
		t.Fatalf("ReadStatus %+v: %v", s, err)
	}
}

func FuzzDecode(f *testing.F) {
	b, _ := Encode(sample())
	f.Add(b)
	f.Add([]byte(`{"format":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Decode(data)
		if err != nil {
			return
		}
		// Anything accepted re-encodes and decodes to the same bytes.
		b1, err := Encode(c)
		if err != nil {
			t.Fatalf("accepted config does not encode: %v", err)
		}
		c2, err := Decode(b1)
		if err != nil {
			t.Fatalf("encoded config does not decode: %v", err)
		}
		b2, _ := Encode(c2)
		if !bytes.Equal(b1, b2) {
			t.Fatal("encoding not stable")
		}
	})
}

func FuzzDecodeStatus(f *testing.F) {
	sb, _ := EncodeStatus(Status{PID: 7, Result: ResultApplied, ConfigHash: Hash(nil), Error: "x",
		Listeners: []ListenerStatus{{Name: "a", Error: "e"}}})
	f.Add(sb)
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := DecodeStatus(data)
		if err != nil {
			return
		}
		for _, txt := range []string{s.Version, s.Error} {
			if len(txt) > MaxStatusText+3 || strings.ContainsAny(txt, "\x00\n\r\x1b") {
				t.Fatalf("unsanitised text %q", txt)
			}
		}
	})
}
