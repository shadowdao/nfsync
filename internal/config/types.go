// Package config holds the two configuration models of nfsync:
//
//   - AgentConfig: the local, trusted agent configuration (spec section 4.1).
//     It is never modifiable by the remote source.
//   - Manifest: the remote, signed configuration document (spec section 4.2).
//
// The Go structs in this file are the source of truth; the JSON Schema in
// schema/ is generated from them (`nfsync schema`).
package config

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SchemaVersion is the highest manifest schema_version this build understands.
// The agent refuses manifests with a newer schema_version.
const SchemaVersion = 1

// ---------------------------------------------------------------------------
// Shared value types
// ---------------------------------------------------------------------------

// Duration is a time.Duration that marshals to and from a Go duration string
// such as "24h" or "90s".
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"30s\" or \"24h\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %v", s, err)
	}
	if v < 0 {
		return fmt.Errorf("duration %q must not be negative", s)
	}
	d.Duration = v
	return nil
}

// PortRange is an inclusive port range. Single ports have From == To.
// In JSON it is either a number (443) or a string ("443" or "8000-8100").
type PortRange struct {
	From uint16
	To   uint16
}

func (p PortRange) String() string {
	if p.From == p.To {
		return strconv.Itoa(int(p.From))
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

func (p PortRange) MarshalJSON() ([]byte, error) {
	if p.From == p.To {
		return json.Marshal(p.From)
	}
	return json.Marshal(p.String())
}

func (p *PortRange) UnmarshalJSON(b []byte) error {
	var n json.Number
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var raw any
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	var s string
	switch v := raw.(type) {
	case json.Number:
		n = v
		s = n.String()
	case string:
		s = v
	default:
		return fmt.Errorf("port must be a number or a \"from-to\" string")
	}
	r, err := ParsePortRange(s)
	if err != nil {
		return err
	}
	*p = r
	return nil
}

// ParsePortRange parses "443" or "8000-8100". Port 0 is rejected.
func ParsePortRange(s string) (PortRange, error) {
	s = strings.TrimSpace(s)
	from, to, isRange := strings.Cut(s, "-")
	a, err := parsePort(from)
	if err != nil {
		return PortRange{}, err
	}
	if !isRange {
		return PortRange{a, a}, nil
	}
	b, err := parsePort(to)
	if err != nil {
		return PortRange{}, err
	}
	if b < a {
		return PortRange{}, fmt.Errorf("port range %q is reversed", s)
	}
	return PortRange{a, b}, nil
}

func parsePort(s string) (uint16, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("invalid port %q (must be 1-65535)", s)
	}
	return uint16(v), nil
}

// Ports groups port ranges by transport protocol.
type Ports struct {
	TCP []PortRange `json:"tcp,omitempty"`
	UDP []PortRange `json:"udp,omitempty"`
}

// ---------------------------------------------------------------------------
// Local agent config (spec 4.1, decisions D4, D5, D7, D9)
// ---------------------------------------------------------------------------

// Mode values for AgentConfig.Mode.
const (
	ModeFilter = "filter"
	ModeProxy  = "proxy" // filter plus the built-in proxy's handoff (M6, decision D18)
)

// DefaultInbound values (decision D4).
const (
	InboundDrop   = "drop"
	InboundAccept = "accept"
)

// AgentConfig is the local, trusted configuration. Precedence when loading:
// CLI flags > environment variables > file. The safe list is merged across
// layers, never overridden.
type AgentConfig struct {
	// Environment must equal the manifest's environment field (D5).
	Environment string `json:"environment"`
	// Mode selects which appliers are registered: "filter" (nftables only)
	// or "proxy" (nftables plus the built-in proxy, driven by the
	// manifest's proxy stanza; decision D18).
	Mode string `json:"mode,omitempty"`
	// Backend selects the firewall backend: "nftables" (default). "iptables" is reserved.
	Backend string        `json:"backend,omitempty"`
	Source  SourceConfig  `json:"source"`
	Trigger TriggerConfig `json:"trigger,omitempty"`
	Signing SigningConfig `json:"signing"`
	// SafeList holds the permanent guardrails. Local-only; always rendered first.
	SafeList []SafeEntry `json:"safe_list,omitempty"`
	// AllowFailOpen lets the agent honor on_failure: "open" from the manifest.
	AllowFailOpen bool `json:"allow_fail_open,omitempty"`
	// DefaultInbound is "drop" (default) or "accept" for locally destined
	// traffic that matches no safe-list entry or policy.
	DefaultInbound string `json:"default_inbound,omitempty"`
	// StateDir holds last-known-good and caches. Default /var/lib/nfsync.
	StateDir string `json:"state_dir,omitempty"`
	// TableName is the only table the agent owns (inet family). Default "nfsync".
	TableName string `json:"table_name,omitempty"`
	// Listen is the address for /healthz and /status. Default 127.0.0.1:9180.
	Listen string `json:"listen,omitempty"`
	// DriftCheckInterval is how often the kernel table is checked against the
	// last applied generation (D9). Default 30s.
	DriftCheckInterval *Duration `json:"drift_check_interval,omitempty"`
	// AllowlistShrinkPercent rejects an allow list that shrinks by more than
	// this percentage versus last applied. Default 50. 0 disables the check.
	AllowlistShrinkPercent *int `json:"allowlist_shrink_percent,omitempty"`
	// ForceVersion, when set, permits applying a manifest whose version is
	// lower than the last applied one (local anti-rollback override).
	ForceVersion bool `json:"force_version,omitempty"`
	// Rollback configures the self-check run after structural changes
	// (spec section 9, D7).
	Rollback RollbackConfig `json:"rollback,omitempty"`
	// Revocation limits how established flows of newly blocked sources
	// are killed (spec section 8). The manifest's per-policy revocation
	// settings can only narrow these.
	Revocation RevocationConfig `json:"revocation,omitempty"`
	// Proxy configures the handoff to the built-in proxy. Used in mode
	// "proxy" only.
	Proxy ProxyConfig `json:"proxy,omitempty"`
	// Log configures the agent's log output and drop logging.
	Log LogConfig `json:"log,omitempty"`
}

// Log formats.
const (
	LogFormatText = "text"
	LogFormatJSON = "json"
)

// LogConfig configures logging. Logs go to stderr (the journal under
// systemd, the container log on Kubernetes); shipping them elsewhere is the
// job of a log shipper (docs/agent-config.md#logs).
type LogConfig struct {
	// Format: "text" (default, logfmt-style) or "json" (one object per
	// line). Every significant line carries an "event" attribute.
	Format string `json:"format,omitempty"`
	// Drops logs dropped packets (opt-in).
	Drops DropLogConfig `json:"drops,omitempty"`
}

// DropLogConfig configures logging of dropped packets: each drop rule gets
// a rate-limited nftables `log group` twin, and the agent turns the packets
// it receives over NFLOG into "drop" events.
type DropLogConfig struct {
	// Enabled turns drop logging on. Default false.
	Enabled bool `json:"enabled,omitempty"`
	// NFLOGGroup is the netfilter log group (0-65535) the rules log to and
	// the agent listens on. Default 2710. Only one process can listen on a
	// group, so pick one no other tool (ulogd, another agent) uses.
	NFLOGGroup *int `json:"nflog_group,omitempty"`
	// RatePerSecond and Burst limit logged packets per rule, in the
	// kernel (nftables `limit`). Defaults 5 and 10. Packets over the limit
	// are still dropped, just not logged.
	RatePerSecond *int `json:"rate_per_second,omitempty"`
	Burst         *int `json:"burst,omitempty"`
	// DefaultInbound also logs the final default_inbound drop (traffic to
	// ports no policy or safe-list entry covers: mostly scans). Default false.
	DefaultInbound bool `json:"default_inbound,omitempty"`
	// MaxEventsPerSecond caps drop events across all rules in the agent;
	// the excess is counted and reported in a "drops_suppressed" event.
	// Default 50.
	MaxEventsPerSecond *int `json:"max_events_per_second,omitempty"`
}

// ProxyConfig is the agent-local part of proxy mode (decision D18, built-in
// proxy: docs/design/builtin-proxy.md). The agent compiles the manifest's
// proxy stanza and the lists its listeners use into config.json in
// HandoffDir; `nfsync proxy` (a separate, unprivileged process) applies it
// and acknowledges it in StatusDir. The manifest can never change these
// settings.
//
// HAProxy is no longer used: haproxy_bin, reload_command and config_dir are
// rejected.
type ProxyConfig struct {
	// CheckTimeout is how long the agent waits for the proxy to acknowledge
	// a new config.json (status.json naming its hash). Default 10s.
	CheckTimeout *Duration `json:"check_timeout,omitempty"`
	// HandoffDir is the directory the agent writes config.json and
	// freshness.json to. It must exist, be owned by root and not be
	// writable by group or others; it is normally setgid with the proxy's
	// group (mode 2750, root:nfsync-proxy). Default /run/nfsync/proxy.
	HandoffDir string `json:"handoff_dir,omitempty"`
	// StatusDir is the directory the proxy writes status.json to (read by
	// the agent). Default /run/nfsync-proxy.
	StatusDir string `json:"status_dir,omitempty"`
	// MaxConnections is the proxy's global connection limit. Default 0:
	// automatic, derived from the proxy's file descriptor limit.
	MaxConnections *int `json:"max_connections,omitempty"`
	// LogConnections selects the proxy's connection events: "all"
	// (default), "denied" (every verdict other than allow) or "none".
	LogConnections string `json:"log_connections,omitempty"`
	// LogRate is the maximum number of connection events per second.
	// Default 1000.
	LogRate *int `json:"log_rate,omitempty"`
}

// RevocationConfig is the agent-local part of revocation (spec section 8).
//
// After an apply that newly blocks sources on a policy port, the agent
// deletes their conntrack entries ("conntrack") and destroys the matching
// local TCP sockets ("sockets"); rule ordering ("rules") already drops the
// next packet and is always on. The effective methods of a policy are the
// intersection of Methods and the policy's revocation.methods.
type RevocationConfig struct {
	// Enabled turns killing of established flows on or off. Default true.
	// When false only "rules" applies.
	Enabled *bool `json:"enabled,omitempty"`
	// Methods is the local allow-list of revocation methods: any of
	// "rules", "conntrack", "sockets", "proxy". Default all four. Leaving
	// out "proxy" forbids the built-in proxy to close established
	// connections of clients a listener's lists newly deny.
	Methods []string `json:"methods,omitempty"`
	// MaxConntrackPercent skips the kill for a policy whose flows to kill
	// exceed this percentage of the conntrack table (never limiting fewer
	// than 100 flows). Default 20; 0 disables this limit (max_kills of the
	// manifest still applies).
	MaxConntrackPercent *int `json:"max_conntrack_percent,omitempty"`
}

// RollbackConfig configures the rollback timer (spec section 9, D7).
//
// After a structural change (anything other than set elements: policies
// added or removed, ports, modes, the safe list, default_inbound, ...) the
// agent runs a self-check every CheckInterval until Window has elapsed. If
// any check fails, it re-applies the previous ruleset (last-known-good, or
// the baseline if it was never configured), keeps the previous config, and
// does not persist the new one. The rejected manifest (by sha256 of its
// bytes) is not tried again until a different manifest is published; that
// memory is not persisted, so an agent restart retries it once.
//
// Built-in checks: the kernel table still matches what was applied, the
// safe-list rules are present, and the agent's own /healthz answers (daemon
// only). Command adds an operator-supplied check. An unreachable config
// source is never a failure (D7).
type RollbackConfig struct {
	// Window is how long the self-check runs after a structural change.
	// Default 30s; "0s" disables the rollback timer.
	Window *Duration `json:"window,omitempty"`
	// CheckInterval is the time between self-checks within the window.
	// Default 5s. The last check runs when the window ends.
	CheckInterval *Duration `json:"check_interval,omitempty"`
	// Command is an optional extra check, an argv list run without a shell
	// (argv[0] is looked up in PATH unless it contains a "/"). Exit status 0
	// means healthy. It runs with NFSYNC_CONFIG_VERSION set to the version
	// being checked.
	Command []string `json:"command,omitempty"`
	// CommandTimeout bounds each run of Command (and of the /healthz
	// request). Default 10s.
	CommandTimeout *Duration `json:"command_timeout,omitempty"`
	// OnListChanges also runs the self-check (and rolls back on failure)
	// after a change that only touches list contents, such as a new allow
	// list that would drop the load balancer's health checks. Default
	// false: list-only changes are applied without a self-check, guarded
	// only by allowlist_shrink_percent.
	OnListChanges bool `json:"on_list_changes,omitempty"`
}

// SourceConfig says where to fetch the remote manifest from.
type SourceConfig struct {
	// Type: "file" | "http" | "s3" | "consul".
	Type string `json:"type"`
	// URL is the base location: a directory path for "file", a base URL for
	// "http", "s3://bucket/prefix/" for "s3", "consul://host:8500/prefix/"
	// (HTTP) or "consul+https://host:8501/prefix/" for "consul" (the prefix
	// is a Consul KV key prefix). The manifest is
	// <URL>/config.json, its signature <URL>/config.json.sig, and lists are
	// resolved relative to <URL>.
	URL string `json:"url"`
	// Manifest overrides the manifest file name (default "config.json").
	Manifest string `json:"manifest,omitempty"`
	// Timeout for a single fetch. Default 30s.
	Timeout *Duration `json:"timeout,omitempty"`

	// The fields below apply to type "s3" only. Credentials always come from
	// the AWS SDK default chain (environment, shared config/credentials
	// files, web identity / IRSA, ECS task role, EC2 instance role via
	// IMDSv2); they are never stored in this file.

	// Region of the bucket. Default: from the SDK chain (AWS_REGION, shared
	// config, EC2 instance metadata); "us-east-1" when Endpoint is set and
	// nothing else resolves. Cloudflare R2 uses "auto".
	Region string `json:"region,omitempty"`
	// Endpoint overrides the S3 endpoint for S3-compatible services, e.g.
	// "https://<account>.r2.cloudflarestorage.com" or "http://minio:9000".
	Endpoint string `json:"endpoint,omitempty"`
	// PathStyle selects path-style addressing (endpoint/bucket/key) instead
	// of virtual-hosted style (bucket.endpoint/key). Usually needed for MinIO.
	PathStyle bool `json:"path_style,omitempty"`
	// Profile selects a named profile from the shared AWS config files.
	Profile string `json:"profile,omitempty"`

	// Consul holds the settings of type "consul" only.
	Consul ConsulSourceConfig `json:"consul,omitempty"`
}

// ConsulSourceConfig configures a Consul KV source. The ACL token is never
// stored in the agent config: it is read from TokenFile, else from the
// file named by CONSUL_HTTP_TOKEN_FILE, else from CONSUL_HTTP_TOKEN. A
// token file is re-read on every request, so it can be rotated in place.
type ConsulSourceConfig struct {
	// TokenFile is a file holding the Consul ACL token (needs "read" on the
	// key prefix).
	TokenFile string `json:"token_file,omitempty"`
	// CAFile is a PEM CA bundle used to verify the Consul server certificate
	// (consul+https:// only). Default: CONSUL_CACERT, else the system roots.
	CAFile string `json:"ca_file,omitempty"`
	// Datacenter to query. Default: the datacenter of the Consul agent the
	// URL points at.
	Datacenter string `json:"datacenter,omitempty"`
}

// Trigger types.
const (
	TriggerStatic = "static"
	TriggerPull   = "pull"
	TriggerWatch  = "watch"
)

// TriggerConfig selects when reconcile runs.
type TriggerConfig struct {
	Type string `json:"type,omitempty"` // default "pull"
	// Interval is the pull interval (default 60s). For "watch" it is the
	// longest time between two reconciles and the blocking query wait
	// (default 5m).
	Interval *Duration `json:"interval,omitempty"`
	// JitterPercent of the interval, applied randomly per cycle. Default 20.
	// Not used by "watch".
	JitterPercent *int `json:"jitter_percent,omitempty"`
}

// SigningConfig lists the ed25519 public keys trusted to sign manifests (D5).
type SigningConfig struct {
	PublicKeys []PublicKey `json:"public_keys"`
}

// PublicKey is one trusted ed25519 key.
type PublicKey struct {
	KeyID string `json:"key_id"`
	// PublicKey is the base64 (std encoding) 32-byte ed25519 public key.
	PublicKey string `json:"public_key"`
}

// SafeEntry is one permanent guardrail: sources allowed to reach the given
// ports regardless of any remote policy. Empty Ports means all ports for the
// protocol; empty Proto means both tcp and udp with the given ports, or all
// traffic if Ports is also empty.
type SafeEntry struct {
	Name    string      `json:"name"`
	Proto   string      `json:"proto,omitempty"` // "tcp" | "udp" | ""
	Ports   []PortRange `json:"ports,omitempty"`
	Sources []string    `json:"sources"` // IPs or CIDRs, v4 and/or v6
}

// ---------------------------------------------------------------------------
// Remote manifest (spec 4.2, decision D5)
// ---------------------------------------------------------------------------

// Manifest is the remote configuration document, published as config.json
// with a detached signature in config.json.sig.
type Manifest struct {
	Schema        string    `json:"$schema,omitempty"`
	SchemaVersion int       `json:"schema_version"`
	Version       uint64    `json:"version"`
	Environment   string    `json:"environment"`
	Expires       time.Time `json:"expires"`
	Filter        *Filter   `json:"filter,omitempty"`
	// Proxy is the proxy stanza (decision D18): what the built-in proxy
	// serves on agents in mode "proxy". Agents in mode "filter" ignore it.
	Proxy *Proxy `json:"proxy,omitempty"`
}

// Filter is the filter stanza: policies and the lists they reference.
type Filter struct {
	Policies []Policy           `json:"policies"`
	Lists    map[string]ListRef `json:"lists"`
}

// Policy modes.
const (
	PolicyAllowListed = "allow_listed"
	PolicyDenyListed  = "deny_listed"
)

// on_failure values.
const (
	FailClosed = "closed"
	// FailClosedNew drops new connections to the policy's ports but lets
	// established ones continue (issue #1): for services whose long-lived
	// connections must survive a config-source outage.
	FailClosedNew = "closed_new"
	FailOpen      = "open"
)

// Policy is one per-port filtering policy (spec section 5).
type Policy struct {
	Name         string      `json:"name"`
	Ports        Ports       `json:"ports"`
	Mode         string      `json:"mode"`
	Allow        []string    `json:"allow,omitempty"`
	Deny         []string    `json:"deny,omitempty"`
	OnFailure    string      `json:"on_failure,omitempty"` // "closed" (default), "closed_new" or "open"
	MaxStaleness *Duration   `json:"max_staleness,omitempty"`
	Revocation   *Revocation `json:"revocation,omitempty"`
}

// Revocation configures how established flows are dropped (spec section 8, M4).
type Revocation struct {
	DropEstablished *bool    `json:"drop_established,omitempty"`
	Methods         []string `json:"methods,omitempty"` // "rules","conntrack","sockets"
	MaxKills        int      `json:"max_kills,omitempty"`
}

// ListRef points to a content-addressed list file.
type ListRef struct {
	// Ref is the path relative to the source base, e.g. lists/x.<sha256>.txt.
	Ref    string `json:"ref"`
	SHA256 string `json:"sha256"`
	// Source optionally overrides the base location for this list.
	Source string `json:"source,omitempty"`
}

// Proxy listener modes. "http" is recognised so validation can explain why
// it is rejected.
const (
	ProxyModeTCP  = "tcp"
	ProxyModeHTTP = "http"
	ProxyModeUDP  = "udp"
)

// Backend health check types.
const (
	HealthCheckTCP  = "tcp"
	HealthCheckHTTP = "http"
	HealthCheckUDP  = "udp"
)

// Backend balance algorithms.
const (
	BalanceRoundRobin = "roundrobin"
	BalanceLeastConn  = "leastconn"
	BalanceSource     = "source"
)

// Proxy is the proxy stanza of the manifest (spec section 14, decision
// D18): TCP listeners on the proxy host and the backends they forward to,
// served by the built-in proxy (`nfsync proxy`). Clients are filtered by
// nftables (filter policies on the listener ports) and, on listeners with
// allow or deny lists, by the proxy itself (typically with accept_proxy,
// where the kernel only sees the load balancer's address).
type Proxy struct {
	Listeners []Listener `json:"listeners"`
	Backends  []Backend  `json:"backends"`
	// Timeouts default to connect 5s, client 10m, server 10m, proxy_header 3s.
	Timeouts *ProxyTimeouts `json:"timeouts,omitempty"`
	// ResolveInterval is how often the proxy re-resolves backend server
	// DNS names. Default 30s, minimum 1s.
	ResolveInterval *Duration `json:"resolve_interval,omitempty"`
}

// Listener is one proxy listener.
type Listener struct {
	Name string `json:"name"`
	// Port is the TCP port to listen on (1-65535).
	Port int `json:"port"`
	// Address is the local IP to bind. Default: all IPv4 addresses.
	// "::" binds all IPv6 and IPv4 addresses.
	Address string `json:"address,omitempty"`
	// Mode is "tcp" (the default) or "udp". A UDP listener forwards each
	// client's datagrams (one flow per client address and port) to one
	// server; it takes neither accept_proxy nor routes, and its backend
	// serves only UDP listeners.
	Mode string `json:"mode,omitempty"`
	// Backend names the backend that receives the connections: on a
	// listener with routes, those that match no route. Optional with routes
	// (unmatched connections are then closed).
	Backend string `json:"backend,omitempty"`
	// Routes choose the backend by the server name (SNI) of a TLS
	// ClientHello, read without terminating TLS, within
	// timeouts.client_hello. The first route that matches wins. TCP only.
	Routes []ListenerRoute `json:"routes,omitempty"`
	// PerClient limits each client address (IPv6: each /64).
	PerClient *PerClientLimits `json:"per_client,omitempty"`
	// AcceptProxy requires a PROXY protocol (v1 or v2) header on every
	// connection, as sent by an upstream load balancer, within
	// timeouts.proxy_header. The kernel then only sees the load balancer's
	// address, so client filtering must use Allow/Deny, which the proxy
	// evaluates against the address in the header.
	AcceptProxy bool `json:"accept_proxy,omitempty"`
	// Allow and Deny name lists of filter.lists. The proxy rejects clients
	// in a deny list, then, if any allow list is given, every client not
	// in one of them. A list change closes established connections of
	// clients that become denied (see Revocation).
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
	// MaxConnections limits concurrent connections on this listener.
	// Default 0: unlimited (only the proxy's global limit applies).
	MaxConnections int `json:"max_connections,omitempty"`
	// OnFailure, MaxStaleness and Revocation work as on filter policies.
	// They are only valid on listeners with allow or deny lists, and
	// revocation.methods is not allowed (the proxy closes its own sockets).
	OnFailure    string      `json:"on_failure,omitempty"` // "closed" (default), "closed_new" or "open"
	MaxStaleness *Duration   `json:"max_staleness,omitempty"`
	Revocation   *Revocation `json:"revocation,omitempty"`
}

// ListenerRoute sends the connections whose TLS server name matches SNI to
// Backend.
type ListenerRoute struct {
	// SNI holds server names: "api.example.com" matches that name,
	// "*.example.com" any name ending in ".example.com". Case is ignored.
	SNI     []string `json:"sni"`
	Backend string   `json:"backend"`
}

// PerClientLimits bound what one client address may use of a listener
// (on UDP listeners: flows). Clients are counted by their address (from the
// PROXY header on accept_proxy listeners); IPv6 clients by their /64.
type PerClientLimits struct {
	// MaxConnections bounds a client's concurrent connections. 0: none.
	MaxConnections int `json:"max_connections,omitempty"`
	// MaxRate bounds a client's new connections per RatePeriod. 0: none.
	MaxRate int `json:"max_rate,omitempty"`
	// RatePeriod is MaxRate's window. Default 10s.
	RatePeriod *Duration `json:"rate_period,omitempty"`
}

// Backend is one proxy backend.
type Backend struct {
	Name string `json:"name"`
	// Balance is "roundrobin" (default), "leastconn" or "source".
	Balance string   `json:"balance,omitempty"`
	Servers []Server `json:"servers"`
	// HealthCheck configures checks of the servers: TCP connect checks by
	// default. Required on backends of UDP listeners.
	HealthCheck *HealthCheck `json:"health_check,omitempty"`
	// SendProxyV2 sends a PROXY protocol v2 header to the servers (also on
	// health checks), so they learn the client address. On UDP backends
	// every datagram to a server carries one.
	SendProxyV2 bool `json:"send_proxy_v2,omitempty"`
	// SlowStart ramps a server's share of new connections up from almost
	// nothing to its weight over this time after it comes back up. Not used
	// with balance "source". Default 0: none.
	SlowStart *Duration `json:"slow_start,omitempty"`
}

// Server is one backend server.
type Server struct {
	Name string `json:"name"`
	// Address is "host:port"; host is an IP address or a DNS name
	// (resolved by the proxy at load and every resolve_interval; an
	// unresolvable name marks the server down, it does not reject the
	// manifest). IPv6 addresses are written in brackets: "[2001:db8::1]:443".
	Address string `json:"address"`
	// Weight is the server's share of new connections relative to the
	// others, 0-256. Default 1; 0 sends it no new connections.
	Weight *int `json:"weight,omitempty"`
	// Backup servers receive connections only while no other server of the
	// backend is available.
	Backup bool `json:"backup,omitempty"`
	// MaxConnections bounds the server's concurrent connections (UDP:
	// flows). 0: unlimited. Above it, TCP connections wait in the backend's
	// queue for up to timeouts.queue.
	MaxConnections int `json:"max_connections,omitempty"`
}

// HealthCheck configures a backend's health check.
type HealthCheck struct {
	// Enabled turns checks on or off. Default true.
	Enabled *bool `json:"enabled,omitempty"`
	// Interval between checks. Default 2s.
	Interval *Duration `json:"interval,omitempty"`
	// Fall is the number of failed checks before a server is marked down.
	// Default 3.
	Fall int `json:"fall,omitempty"`
	// Rise is the number of passed checks before a server is marked up.
	// Default 2.
	Rise int `json:"rise,omitempty"`
	// Type is "tcp" (default: connect, then optionally send and expect),
	// "http" (a GET request, expecting a status) or "udp" (send a datagram,
	// expect a reply).
	Type string `json:"type,omitempty"`
	// Port checks this port instead of the server's. Default 0: the
	// server's port.
	Port int `json:"port,omitempty"`
	// Send is written after connecting (tcp) or sent (udp, required there);
	// SendHex is the same as hex for binary payloads. At most one of them.
	Send    string `json:"send,omitempty"`
	SendHex string `json:"send_hex,omitempty"`
	// Expect must occur in what the server sends back (tcp, udp); ExpectHex
	// as hex. Unset: any reply passes on udp, a connect passes on tcp.
	Expect    string `json:"expect,omitempty"`
	ExpectHex string `json:"expect_hex,omitempty"`
	// HTTP configures an "http" check.
	HTTP *HTTPCheck `json:"http,omitempty"`
	// TLS runs a tcp or http check over TLS (certificates are not
	// verified: the check tests liveness, not identity).
	TLS bool `json:"tls,omitempty"`
}

// HTTPCheck configures an "http" health check.
type HTTPCheck struct {
	// Path is the request path. Default "/".
	Path string `json:"path,omitempty"`
	// Host is the Host header. Default: the server's host.
	Host string `json:"host,omitempty"`
	// ExpectStatus lists the passing status codes. Default: 200-399.
	ExpectStatus []int `json:"expect_status,omitempty"`
}

// ProxyTimeouts are the proxy's connect, inactivity and PROXY header
// timeouts.
type ProxyTimeouts struct {
	// Connect bounds connection attempts to a server. Default 5s.
	Connect *Duration `json:"connect,omitempty"`
	// Client is the inactivity timeout on the client side. Default 10m.
	Client *Duration `json:"client,omitempty"`
	// Server is the inactivity timeout on the server side. Default 10m.
	Server *Duration `json:"server,omitempty"`
	// ProxyHeader is the deadline from accept for the complete PROXY
	// header on accept_proxy listeners. Default 3s.
	ProxyHeader *Duration `json:"proxy_header,omitempty"`
	// Queue bounds how long a connection waits for a server below its
	// max_connections. Default 5s.
	Queue *Duration `json:"queue,omitempty"`
	// ClientHello is the deadline from accept (after the PROXY header) for
	// the TLS ClientHello on listeners with routes. Default 5s.
	ClientHello *Duration `json:"client_hello,omitempty"`
	// UDP is the idle timeout of a UDP flow. Default 30s.
	UDP *Duration `json:"udp,omitempty"`
}
