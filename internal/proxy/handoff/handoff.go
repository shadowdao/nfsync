// Package handoff is the contract between the agent (nfsync run) and the
// built-in proxy (nfsync proxy); see docs/design/builtin-proxy.md section
// 3.2.
//
// The agent is the only component that fetches and verifies manifests. After
// it has applied nftables it writes, by atomic rename into a root-owned
// directory on tmpfs:
//
//   - config.json: everything the proxy enforces, with every default filled
//     in. Deterministic: the same stanza and lists always give the same
//     bytes, so an unchanged config never changes the file or its hash.
//   - freshness.json: the time staleness counts from, rewritten every pass.
//     Kept apart so that it never changes config.json's hash.
//
// The proxy writes status.json into its own runtime directory: the hash of
// the config it applied, the result and per-listener bind results, and a
// heartbeat. The agent treats it as untrusted input.
//
// Both sides validate config.json (Decode); the proxy never serves a
// document that fails validation.
package handoff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
)

// Format is the config.json format version. A proxy refuses any other.
const Format = 1

// File names.
const (
	ConfigFile    = "config.json"
	FreshnessFile = "freshness.json"
	StatusFile    = "status.json"
)

// Read limits.
const (
	// MaxConfigSize bounds config.json (the list size limit, D23).
	MaxConfigSize = 256 << 20
	// MaxFreshnessSize bounds freshness.json.
	MaxFreshnessSize = 4 << 10
	// MaxStatusSize bounds status.json (read by the agent).
	MaxStatusSize = 64 << 10
	// MaxStatusText caps free-text fields of status.json after reading.
	MaxStatusText = 512
)

// Connection logging levels (Local.LogConnections).
const (
	LogAll    = "all"
	LogDenied = "denied"
	LogNone   = "none"
)

// Status results.
const (
	ResultApplied  = "applied"
	ResultRejected = "rejected"
)

// Duration is a time.Duration written as a Go duration string ("5s").
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("duration must be a string")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(v)
	return nil
}

// D returns d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Config is config.json.
type Config struct {
	Format          int    `json:"format"`
	ManifestVersion int64  `json:"manifest_version"`
	ManifestSHA256  string `json:"manifest_sha256"`
	// Local holds the agent's trusted local settings that the proxy needs.
	Local Local `json:"local"`
	Proxy Proxy `json:"proxy"`
	// Lists holds every list a listener names.
	Lists map[string]List `json:"lists,omitempty"`
	// NoRevoke is set when the agent restores a previous config (rollback):
	// the proxy then closes no established connections for this change
	// (D14: rolled-back changes never revoke).
	NoRevoke bool `json:"no_revoke,omitempty"`
}

// Local is the part of agent.json the proxy enforces.
type Local struct {
	// AllowFailOpen lets a listener's on_failure "open" take effect.
	AllowFailOpen bool `json:"allow_fail_open"`
	// Revocation allows the proxy to close established connections of
	// clients that became denied (agent revocation.methods includes
	// "proxy"). Without it the manifest cannot make it do so (D14).
	Revocation bool `json:"revocation"`
	// MaxConnections is the global connection limit; 0 means automatic.
	MaxConnections int `json:"max_connections"`
	// LogConnections is LogAll, LogDenied or LogNone.
	LogConnections string `json:"log_connections"`
	// LogRate is the maximum number of connection events per second.
	LogRate int `json:"log_rate"`
}

// Proxy is the manifest's proxy stanza with every default filled in.
type Proxy struct {
	Listeners       []Listener `json:"listeners"`
	Backends        []Backend  `json:"backends"`
	Timeouts        Timeouts   `json:"timeouts"`
	ResolveInterval Duration   `json:"resolve_interval"`
}

// Listener is one listener.
type Listener struct {
	Name string `json:"name"`
	// Address is the IP to bind: "0.0.0.0" (all IPv4), "::" (dual stack),
	// or a specific address.
	Address     string   `json:"address"`
	Port        int      `json:"port"`
	Backend     string   `json:"backend"`
	AcceptProxy bool     `json:"accept_proxy"`
	Allow       []string `json:"allow,omitempty"`
	Deny        []string `json:"deny,omitempty"`
	// MaxConnections is the per-listener limit; 0 means unlimited.
	MaxConnections int `json:"max_connections"`
	// MaxStaleness is 0 when staleness is not enforced on this listener.
	MaxStaleness Duration `json:"max_staleness"`
	// OnFailure is config.FailClosed, FailClosedNew or FailOpen.
	OnFailure string `json:"on_failure"`
	// DropEstablished closes established connections of clients that
	// become denied (subject to Local.Revocation and MaxKills).
	DropEstablished bool `json:"drop_established"`
	// MaxKills caps the connections closed by one list change; 0 means
	// no cap.
	MaxKills int `json:"max_kills"`
	// Mode is "" (TCP) or ModeUDP. New fields are omitted when unused, so
	// a config that uses none of them stays readable by older proxies.
	Mode string `json:"mode,omitempty"`
	// Routes choose the backend by TLS server name; Backend is then the
	// default and may be empty.
	Routes    []Route    `json:"routes,omitempty"`
	PerClient *PerClient `json:"per_client,omitempty"`
}

// ModeUDP is a UDP listener's Mode.
const ModeUDP = "udp"

// Route is a listener route. SNI entries are lowercase: a name, or
// "*.suffix" for every name ending in ".suffix".
type Route struct {
	SNI     []string `json:"sni"`
	Backend string   `json:"backend"`
}

// PerClient are a listener's per-client limits (0: none).
type PerClient struct {
	MaxConnections int      `json:"max_connections,omitempty"`
	MaxRate        int      `json:"max_rate,omitempty"`
	RatePeriod     Duration `json:"rate_period,omitempty"`
}

// Filtered reports whether the proxy evaluates lists on this listener.
func (l Listener) Filtered() bool { return len(l.Allow)+len(l.Deny) > 0 }

// Backend is one backend.
type Backend struct {
	Name string `json:"name"`
	// Balance is config.BalanceRoundRobin, BalanceLeastConn or
	// BalanceSource.
	Balance     string      `json:"balance"`
	Servers     []Server    `json:"servers"`
	HealthCheck HealthCheck `json:"health_check"`
	SendProxyV2 bool        `json:"send_proxy_v2"`
	SlowStart   Duration    `json:"slow_start,omitempty"`
}

// Server is one backend server. Address is "host:port"; host is an IP
// address or a DNS name the proxy resolves.
type Server struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	// Weight is 0-256; nil means 1.
	Weight         *int `json:"weight,omitempty"`
	Backup         bool `json:"backup,omitempty"`
	MaxConnections int  `json:"max_connections,omitempty"`
}

// W returns the server's weight.
func (s Server) W() int {
	if s.Weight == nil {
		return 1
	}
	return *s.Weight
}

// HealthCheck is a backend's check.
type HealthCheck struct {
	Enabled  bool     `json:"enabled"`
	Interval Duration `json:"interval"`
	Fall     int      `json:"fall"`
	Rise     int      `json:"rise"`
	// Type is "" (tcp), "http" or "udp" (config.HealthCheck*).
	Type string `json:"type,omitempty"`
	// Port replaces the server's port when not 0.
	Port int `json:"port,omitempty"`
	// Send and Expect are hex: what a tcp or udp check sends, and what must
	// occur in the reply.
	Send   string `json:"send,omitempty"`
	Expect string `json:"expect,omitempty"`
	// HTTP is set on http checks.
	HTTP *HTTPCheck `json:"http,omitempty"`
	TLS  bool       `json:"tls,omitempty"`
}

// HTTPCheck is an http check. Host empty: the server's host. ExpectStatus
// empty: 200-399.
type HTTPCheck struct {
	Path         string `json:"path"`
	Host         string `json:"host,omitempty"`
	ExpectStatus []int  `json:"expect_status,omitempty"`
}

// Timeouts are the proxy timeouts (design note section 2.6).
type Timeouts struct {
	Connect     Duration `json:"connect"`
	Client      Duration `json:"client"`
	Server      Duration `json:"server"`
	ProxyHeader Duration `json:"proxy_header"`
	// Queue, ClientHello and UDP: 0 means the default (5s, 5s, 30s).
	Queue       Duration `json:"queue,omitempty"`
	ClientHello Duration `json:"client_hello,omitempty"`
	UDP         Duration `json:"udp,omitempty"`
}

// Defaults of the Timeouts fields that may be 0.
const (
	DefaultQueueTimeout       = 5 * time.Second
	DefaultClientHelloTimeout = 5 * time.Second
	DefaultUDPTimeout         = 30 * time.Second
)

// Or returns d, or def when d is 0.
func (d Duration) Or(def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return time.Duration(d)
}

// List is one list: prefixes in canonical order (IPv4 before IPv6, each
// sorted by address then length), masked and unique.
type List struct {
	Entries []Entry `json:"entries"`
}

// Entry is one list entry. Expires is set only for entries that expire.
type Entry struct {
	Prefix  netip.Prefix `json:"p"`
	Expires *time.Time   `json:"x,omitempty"`
}

// ListFrom converts a normalised list.
func ListFrom(l lists.List) List {
	out := List{Entries: make([]Entry, 0, l.Len())}
	for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
		for _, p := range fam {
			e := Entry{Prefix: p.Masked()}
			if t, ok := l.Expires[p]; ok && !t.IsZero() {
				u := t.UTC()
				e.Expires = &u
			}
			out.Entries = append(out.Entries, e)
		}
	}
	sortEntries(out.Entries)
	return out
}

// Lists converts back. The result is suitable for lists consumers and
// internal/proxy/ipset.
func (l List) Lists() lists.List {
	var out lists.List
	for _, e := range l.Entries {
		if e.Prefix.Addr().Is4() {
			out.V4 = append(out.V4, e.Prefix)
		} else {
			out.V6 = append(out.V6, e.Prefix)
		}
		if e.Expires != nil {
			if out.Expires == nil {
				out.Expires = map[netip.Prefix]time.Time{}
			}
			out.Expires[e.Prefix] = *e.Expires
		}
	}
	return out
}

func comparePrefix(a, b netip.Prefix) int {
	if a.Addr().Is4() != b.Addr().Is4() {
		if a.Addr().Is4() {
			return -1
		}
		return 1
	}
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func sortEntries(es []Entry) {
	slices.SortFunc(es, func(a, b Entry) int { return comparePrefix(a.Prefix, b.Prefix) })
}

// Encode returns the canonical bytes of c (compact JSON and a newline).
// It validates c first. Equal configs give equal bytes.
func Encode(c *Config) ([]byte, error) {
	n := *c
	n.Lists = make(map[string]List, len(c.Lists))
	for name, l := range c.Lists {
		es := slices.Clone(l.Entries)
		for i := range es {
			es[i].Prefix = es[i].Prefix.Masked()
			if es[i].Expires != nil {
				u := es[i].Expires.UTC()
				es[i].Expires = &u
			}
		}
		sortEntries(es)
		if es == nil {
			es = []Entry{}
		}
		n.Lists[name] = List{Entries: es}
	}
	if len(n.Lists) == 0 {
		n.Lists = nil
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(&n)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Hash is the hex sha256 of config.json bytes, as reported in status.json.
func Hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Decode parses and validates config.json strictly: unknown fields,
// trailing data, another format version, or any validation error is
// rejected.
func Decode(b []byte) (*Config, error) {
	var c Config
	if err := decodeStrict(b, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("decode: trailing data after the document")
	}
	return nil
}

var (
	nameRE   = regexp.MustCompile(config.NamePattern)
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// hostRE accepts DNS names (backend server hosts).
	hostRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)
)

// Validate checks c. Errors name the JSON path.
func (c *Config) Validate() error {
	if c.Format != Format {
		return fmt.Errorf("format: %d is not supported (want %d)", c.Format, Format)
	}
	if c.ManifestVersion < 0 {
		return errors.New("manifest_version: must not be negative")
	}
	if !sha256RE.MatchString(c.ManifestSHA256) {
		return errors.New("manifest_sha256: must be 64 lowercase hex digits")
	}
	switch c.Local.LogConnections {
	case LogAll, LogDenied, LogNone:
	default:
		return fmt.Errorf("local.log_connections: %q is not one of all, denied, none", c.Local.LogConnections)
	}
	if c.Local.LogRate < 1 {
		return errors.New("local.log_rate: must be at least 1")
	}
	if c.Local.MaxConnections < 0 {
		return errors.New("local.max_connections: must not be negative")
	}
	p := &c.Proxy
	t := p.Timeouts
	for _, d := range []struct {
		path string
		v    Duration
	}{{"connect", t.Connect}, {"client", t.Client}, {"server", t.Server}, {"proxy_header", t.ProxyHeader}} {
		if d.v <= 0 {
			return fmt.Errorf("proxy.timeouts.%s: must be positive", d.path)
		}
	}
	if p.ResolveInterval.D() < time.Second {
		return errors.New("proxy.resolve_interval: must be at least 1s")
	}
	for _, d := range []struct {
		path string
		v    Duration
	}{{"queue", t.Queue}, {"client_hello", t.ClientHello}, {"udp", t.UDP}} {
		if d.v < 0 {
			return fmt.Errorf("proxy.timeouts.%s: must not be negative", d.path)
		}
	}
	backends := map[string]bool{}
	for i, b := range p.Backends {
		at := fmt.Sprintf("proxy.backends[%d]", i)
		if !nameRE.MatchString(b.Name) {
			return fmt.Errorf("%s.name: %q is not a valid name", at, b.Name)
		}
		if backends[b.Name] {
			return fmt.Errorf("%s.name: duplicate backend %q", at, b.Name)
		}
		backends[b.Name] = true
		switch b.Balance {
		case config.BalanceRoundRobin, config.BalanceLeastConn, config.BalanceSource:
		default:
			return fmt.Errorf("%s.balance: %q is not one of roundrobin, leastconn, source", at, b.Balance)
		}
		if len(b.Servers) == 0 {
			return fmt.Errorf("%s.servers: at least one server is required", at)
		}
		servers := map[string]bool{}
		for j, s := range b.Servers {
			sat := fmt.Sprintf("%s.servers[%d]", at, j)
			if !nameRE.MatchString(s.Name) {
				return fmt.Errorf("%s.name: %q is not a valid name", sat, s.Name)
			}
			if servers[s.Name] {
				return fmt.Errorf("%s.name: duplicate server %q", sat, s.Name)
			}
			servers[s.Name] = true
			if err := checkHostPort(s.Address); err != nil {
				return fmt.Errorf("%s.address: %v", sat, err)
			}
			if w := s.W(); w < 0 || w > 256 || s.MaxConnections < 0 {
				return fmt.Errorf("%s: weight must be 0-256 and max_connections not negative", sat)
			}
		}
		hc := b.HealthCheck
		if hc.Interval <= 0 || hc.Fall < 1 || hc.Rise < 1 {
			return fmt.Errorf("%s.health_check: interval must be positive and fall and rise at least 1", at)
		}
		if err := hc.validate(); err != nil {
			return fmt.Errorf("%s.health_check.%v", at, err)
		}
		if b.SlowStart < 0 {
			return fmt.Errorf("%s.slow_start: must not be negative", at)
		}
	}
	for name, l := range c.Lists {
		if !nameRE.MatchString(name) {
			return fmt.Errorf("lists: %q is not a valid name", name)
		}
		for i, e := range l.Entries {
			at := fmt.Sprintf("lists.%s.entries[%d]", name, i)
			if !e.Prefix.IsValid() || e.Prefix != e.Prefix.Masked() || e.Prefix.Addr().Zone() != "" || e.Prefix.Addr().Is4In6() {
				return fmt.Errorf("%s: %q is not a canonical prefix", at, e.Prefix)
			}
			if i > 0 && comparePrefix(l.Entries[i-1].Prefix, e.Prefix) >= 0 {
				return fmt.Errorf("%s: entries must be sorted and unique", at)
			}
			if e.Expires != nil && (e.Expires.IsZero() || e.Expires.Location() != time.UTC) {
				return fmt.Errorf("%s.x: expiry must be a UTC time", at)
			}
		}
	}
	names := map[string]bool{}
	binds := map[string]string{}
	for i, l := range p.Listeners {
		at := fmt.Sprintf("proxy.listeners[%d]", i)
		if !nameRE.MatchString(l.Name) {
			return fmt.Errorf("%s.name: %q is not a valid name", at, l.Name)
		}
		if names[l.Name] {
			return fmt.Errorf("%s.name: duplicate listener %q", at, l.Name)
		}
		names[l.Name] = true
		a, err := netip.ParseAddr(l.Address)
		if err != nil || a.Zone() != "" || a.Is4In6() {
			return fmt.Errorf("%s.address: %q is not an IP address", at, l.Address)
		}
		if l.Port < 1 || l.Port > 65535 {
			return fmt.Errorf("%s.port: %d is not in 1-65535", at, l.Port)
		}
		key := l.Mode + "/" + netip.AddrPortFrom(a, uint16(l.Port)).String()
		if other, ok := binds[key]; ok {
			return fmt.Errorf("%s: %s is also used by listener %q", at, key, other)
		}
		binds[key] = l.Name
		if !backends[l.Backend] && (l.Backend != "" || len(l.Routes) == 0) {
			return fmt.Errorf("%s.backend: unknown backend %q", at, l.Backend)
		}
		if err := l.validateNew(backends); err != nil {
			return fmt.Errorf("%s.%v", at, err)
		}
		for _, ref := range []struct {
			field string
			names []string
		}{{"allow", l.Allow}, {"deny", l.Deny}} {
			for j, n := range ref.names {
				if _, ok := c.Lists[n]; !ok {
					return fmt.Errorf("%s.%s[%d]: unknown list %q", at, ref.field, j, n)
				}
			}
		}
		if l.MaxConnections < 0 || l.MaxKills < 0 || l.MaxStaleness < 0 {
			return fmt.Errorf("%s: max_connections, max_kills and max_staleness must not be negative", at)
		}
		switch l.OnFailure {
		case config.FailClosed, config.FailClosedNew, config.FailOpen:
		default:
			return fmt.Errorf("%s.on_failure: %q is not one of closed, closed_new, open", at, l.OnFailure)
		}
		if l.MaxStaleness > 0 && !l.Filtered() {
			return fmt.Errorf("%s.max_staleness: only valid on a listener with allow or deny lists", at)
		}
	}
	return nil
}

// validateNew checks the listener fields added after format 1's first
// release. Errors start with the field name.
func (l Listener) validateNew(backends map[string]bool) error {
	switch l.Mode {
	case "":
	case ModeUDP:
		if l.AcceptProxy || len(l.Routes) > 0 {
			return errors.New("mode: udp listeners take neither accept_proxy nor routes")
		}
	default:
		return fmt.Errorf("mode: %q is not one of \"\", udp", l.Mode)
	}
	for i, r := range l.Routes {
		if !backends[r.Backend] {
			return fmt.Errorf("routes[%d].backend: unknown backend %q", i, r.Backend)
		}
		if len(r.SNI) == 0 {
			return fmt.Errorf("routes[%d].sni: at least one name is required", i)
		}
		for j, n := range r.SNI {
			name := strings.TrimPrefix(n, "*.")
			if n != strings.ToLower(n) || len(n) > 253 || !hostRE.MatchString(strings.ReplaceAll(name, "_", "-")) || strings.HasSuffix(name, ".") {
				return fmt.Errorf("routes[%d].sni[%d]: %q is not a lowercase name or *.name", i, j, n)
			}
		}
	}
	if pc := l.PerClient; pc != nil {
		if pc.MaxConnections < 0 || pc.MaxRate < 0 || (pc.MaxRate > 0 && pc.RatePeriod < Duration(time.Second)) {
			return errors.New("per_client: limits must not be negative and rate_period must be at least 1s with max_rate")
		}
	}
	return nil
}

// validate checks the check fields added after format 1's first release.
// Errors start with the field name.
func (hc HealthCheck) validate() error {
	switch hc.Type {
	case "", "tcp", "http", "udp":
	default:
		return fmt.Errorf("type: %q is not one of tcp, http, udp", hc.Type)
	}
	if hc.Port < 0 || hc.Port > 65535 {
		return fmt.Errorf("port: %d is not in 0-65535", hc.Port)
	}
	for _, f := range []struct{ name, v string }{{"send", hc.Send}, {"expect", hc.Expect}} {
		if _, err := hex.DecodeString(f.v); err != nil {
			return fmt.Errorf("%s: not hex: %v", f.name, err)
		}
	}
	if hc.Type == "udp" && hc.Send == "" {
		return errors.New("send: required with type udp")
	}
	if (hc.Type == "http") != (hc.HTTP != nil) {
		return errors.New("http: required with type http and only valid there")
	}
	if h := hc.HTTP; h != nil {
		if !strings.HasPrefix(h.Path, "/") || strings.ContainsFunc(h.Path+h.Host, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
			return errors.New("http: path must start with / and path and host must be printable ASCII without spaces")
		}
		for _, c := range h.ExpectStatus {
			if c < 100 || c > 599 {
				return fmt.Errorf("http.expect_status: %d is not in 100-599", c)
			}
		}
	}
	return nil
}

func checkHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("%q is not host:port", s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return fmt.Errorf("%q: port must be 1-65535", s)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || a.Is4In6() || a.IsUnspecified() {
			return fmt.Errorf("%q: not a usable server address", s)
		}
		return nil
	}
	if len(host) > 253 || !hostRE.MatchString(host) {
		return fmt.Errorf("%q: host is neither an IP address nor a DNS name", s)
	}
	return nil
}

// Freshness is freshness.json.
type Freshness struct {
	// StalenessReference is the instant staleness counts from: the last
	// source contact, or the enforced manifest's expiry under D23(a).
	StalenessReference time.Time `json:"staleness_reference"`
	// WrittenAt is when the agent wrote the file.
	WrittenAt time.Time `json:"written_at"`
}

// EncodeFreshness returns freshness.json bytes.
func EncodeFreshness(f Freshness) ([]byte, error) {
	f.StalenessReference = f.StalenessReference.UTC()
	f.WrittenAt = f.WrittenAt.UTC()
	b, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecodeFreshness parses freshness.json strictly.
func DecodeFreshness(b []byte) (Freshness, error) {
	var f Freshness
	if err := decodeStrict(b, &f); err != nil {
		return Freshness{}, err
	}
	if f.StalenessReference.IsZero() || f.WrittenAt.IsZero() {
		return Freshness{}, errors.New("freshness: staleness_reference and written_at are required")
	}
	return f, nil
}

// Status is status.json, written by the proxy.
type Status struct {
	PID         int       `json:"pid"`
	Version     string    `json:"version"`
	StartedAt   time.Time `json:"started_at"`
	HeartbeatAt time.Time `json:"heartbeat_at"`
	// ConfigHash is Hash of the config.json bytes last processed ("" when
	// none yet); Result says whether they were applied.
	ConfigHash string `json:"config_hash"`
	// Result is ResultApplied or ResultRejected ("" when no config yet).
	Result    string           `json:"result"`
	Error     string           `json:"error,omitempty"`
	Listeners []ListenerStatus `json:"listeners,omitempty"`
}

// ListenerStatus is one listener's bind result.
type ListenerStatus struct {
	Name  string `json:"name"`
	Bound bool   `json:"bound"`
	Error string `json:"error,omitempty"`
}

// EncodeStatus returns status.json bytes.
func EncodeStatus(s Status) ([]byte, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// DecodeStatus parses status.json from the proxy, which the agent does not
// trust: strict decoding, a fixed set of results, and free text sanitised
// and capped.
func DecodeStatus(b []byte) (Status, error) {
	if len(b) > MaxStatusSize {
		return Status{}, errors.New("status: too large")
	}
	var s Status
	if err := decodeStrict(b, &s); err != nil {
		return Status{}, err
	}
	switch s.Result {
	case "", ResultApplied, ResultRejected:
	default:
		return Status{}, fmt.Errorf("status: unknown result %q", cleanText(s.Result))
	}
	if s.ConfigHash != "" && !sha256RE.MatchString(s.ConfigHash) {
		return Status{}, errors.New("status: config_hash is not a sha256")
	}
	if len(s.Listeners) > 1024 {
		return Status{}, errors.New("status: too many listeners")
	}
	s.Version = cleanText(s.Version)
	s.Error = cleanText(s.Error)
	for i := range s.Listeners {
		s.Listeners[i].Name = cleanText(s.Listeners[i].Name)
		s.Listeners[i].Error = cleanText(s.Listeners[i].Error)
	}
	return s, nil
}

// cleanText replaces control characters and caps s at MaxStatusText bytes.
func cleanText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return '?'
		}
		return r
	}, s)
	if len(s) > MaxStatusText {
		// Cutting may split a rune; drop the partial bytes.
		s = strings.ToValidUTF8(s[:MaxStatusText], "") + "..."
	}
	return s
}
