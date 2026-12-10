package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/sign"
)

// Agent config defaults (spec 4.1 and D7).
const (
	DefaultConfigPath             = "/etc/nfsync/agent.json"
	DefaultBackend                = "nftables"
	DefaultStateDir               = "/var/lib/nfsync"
	DefaultTableName              = "nfsync"
	DefaultListen                 = "127.0.0.1:9180"
	DefaultManifestName           = "config.json"
	DefaultPullInterval           = 60 * time.Second
	DefaultJitterPercent          = 20
	DefaultDriftCheckInterval     = 30 * time.Second
	DefaultAllowlistShrinkPercent = 50
	DefaultSourceTimeout          = 30 * time.Second
	DefaultRollbackWindow         = 30 * time.Second
	DefaultNFLOGGroup             = 2710
	DefaultDropLogRate            = 5
	DefaultDropLogBurst           = 10
	DefaultDropLogMaxEvents       = 50
	DefaultRollbackCheckInterval  = 5 * time.Second
	DefaultRollbackCommandTimeout = 10 * time.Second
	// DefaultMaxConntrackPercent is revocation.max_conntrack_percent.
	DefaultMaxConntrackPercent = 20
	// DefaultMaxKills is a policy's revocation.max_kills when unset (D7).
	DefaultMaxKills = 5000
	// Proxy mode (D18, built-in proxy).
	DefaultProxyCheckTimeout   = 10 * time.Second
	DefaultProxyHandoffDir     = "/run/nfsync/proxy"
	DefaultProxyStatusDir      = "/run/nfsync-proxy"
	DefaultProxyLogConnections = ProxyLogAll
	DefaultProxyLogRate        = 1000
)

// proxy.log_connections values.
const (
	ProxyLogAll    = "all"
	ProxyLogDenied = "denied"
	ProxyLogNone   = "none"
)

// HAProxyRemoved explains why the HAProxy settings of proxy mode (file
// keys, environment variables, flags) are rejected (0.3.0, design note
// "built-in proxy", decision 1).
const HAProxyRemoved = "removed: HAProxy is no longer used; proxy mode runs the built-in proxy " +
	"(nfsync proxy, nfsync-proxy.service), which gets its config from the agent through proxy.handoff_dir. " +
	"Delete this setting (see docs/proxy-mode.md)"

// removedAgentKeys are agent-config keys that were removed, by the struct
// they belonged to, with the reason given when a file still sets them.
var removedAgentKeys = map[reflect.Type]map[string]string{
	reflect.TypeFor[ProxyConfig](): {
		"haproxy_bin":    HAProxyRemoved,
		"reload_command": HAProxyRemoved,
		"config_dir":     HAProxyRemoved,
	},
}

// removedAgentEnv are environment variables that were removed.
var removedAgentEnv = []string{"NFSYNC_PROXY_HAPROXY_BIN", "NFSYNC_PROXY_RELOAD_COMMAND", "NFSYNC_PROXY_CONFIG_DIR"}

// DefaultWatchInterval is trigger.interval for the watch trigger: the
// blocking query wait and the longest time between two reconciles.
const DefaultWatchInterval = 5 * time.Minute

// AllRevocationMethods is the default local revocation.methods.
var AllRevocationMethods = []string{RevokeRules, RevokeConntrack, RevokeSockets, RevokeProxy}

// Source types.
const (
	SourceFile   = "file"
	SourceHTTP   = "http"
	SourceS3     = "s3"
	SourceConsul = "consul"
)

// Backends.
const (
	BackendNftables = "nftables"
	BackendIptables = "iptables" // reserved (D2), not yet implemented
)

// AgentFlags carries agent settings given on the command line. Zero values
// (empty string, nil pointer, nil slice) mean "not set". Error locations use
// the conventional flag names shown in the field comments.
type AgentFlags struct {
	Environment            string         // --environment
	Mode                   string         // --mode
	Backend                string         // --backend
	SourceType             string         // --source-type
	SourceURL              string         // --source-url
	SourceManifest         string         // --source-manifest
	SourceTimeout          *time.Duration // --source-timeout
	SourceRegion           string         // --source-region (s3)
	SourceEndpoint         string         // --source-endpoint (s3)
	SourcePathStyle        *bool          // --source-path-style (s3)
	SourceProfile          string         // --source-profile (s3)
	SourceConsulTokenFile  string         // --source-consul-token-file
	SourceConsulCAFile     string         // --source-consul-ca-file
	SourceConsulDatacenter string         // --source-consul-datacenter
	TriggerType            string         // --trigger
	TriggerInterval        *time.Duration // --interval
	JitterPercent          *int           // --jitter-percent
	DefaultInbound         string         // --default-inbound
	StateDir               string         // --state-dir
	TableName              string         // --table-name
	Listen                 string         // --listen
	DriftCheckInterval     *time.Duration // --drift-check-interval
	AllowlistShrinkPercent *int           // --allowlist-shrink-percent
	AllowFailOpen          *bool          // --allow-fail-open
	ForceVersion           *bool          // --force-version
	RollbackWindow         *time.Duration // --rollback-window
	RollbackCheckInterval  *time.Duration // --rollback-check-interval
	RollbackCommandTimeout *time.Duration // --rollback-command-timeout
	RollbackOnListChanges  *bool          // --rollback-on-list-changes
	LogFormat              string         // --log-format
	LogDropsEnabled        *bool          // --log-drops-enabled
	LogDropsNFLOGGroup     *int           // --log-drops-nflog-group
	LogDropsRate           *int           // --log-drops-rate-per-second
	LogDropsBurst          *int           // --log-drops-burst
	LogDropsDefault        *bool          // --log-drops-default-inbound
	LogDropsMaxEvents      *int           // --log-drops-max-events-per-second
	// RollbackCommand: JSON array or space-separated words (--rollback-command).
	RollbackCommand               string
	RevocationEnabled             *bool          // --revocation-enabled
	RevocationMethods             string         // --revocation-methods, comma-separated
	RevocationMaxConntrackPercent *int           // --revocation-max-conntrack-percent
	ProxyCheckTimeout             *time.Duration // --proxy-check-timeout
	ProxyHandoffDir               string         // --proxy-handoff-dir
	ProxyStatusDir                string         // --proxy-status-dir
	ProxyMaxConnections           *int           // --proxy-max-connections
	ProxyLogConnections           string         // --proxy-log-connections
	ProxyLogRate                  *int           // --proxy-log-rate
	// PublicKeys: each "key_id:base64-public-key" (--public-key, repeatable).
	PublicKeys []string
	// SafeList: each in the safe-list spec format of ParseSafeListSpec
	// (--safe-list, repeatable; one value may also hold several entries
	// separated by ";").
	SafeList []string
}

// LoadAgentConfig resolves the local agent configuration from, in increasing
// precedence, the JSON file at path (skipped when path is ""), environment
// variables (env; pass nil for none) and command-line flags. Defaults are
// then applied and the result validated.
//
// Scalars and the public key list are overridden by higher layers (a layer
// that sets public keys replaces the whole list). The safe list is merged,
// never overridden (spec 4.1): the result is the union of the entries of all
// layers. An entry that appears identically in several layers is kept once;
// two different entries with the same name are an error naming both
// locations, so a layer can never silently replace another layer's
// guardrail.
//
// The file is parsed strictly (unknown or duplicate keys are rejected with
// their JSON path). Since the file is only one layer, it need not contain
// environment, source or signing; those are required after merging.
//
// Environment variables (all optional):
//
//	NFSYNC_ENVIRONMENT               environment
//	NFSYNC_MODE                      mode ("filter" | "proxy")
//	NFSYNC_BACKEND                   backend ("nftables")
//	NFSYNC_SOURCE_TYPE               source.type ("file" | "http" | "s3" | "consul")
//	NFSYNC_SOURCE_URL                source.url
//	NFSYNC_SOURCE_MANIFEST           source.manifest
//	NFSYNC_SOURCE_TIMEOUT            source.timeout (Go duration, "30s")
//	NFSYNC_SOURCE_REGION             source.region (s3)
//	NFSYNC_SOURCE_ENDPOINT           source.endpoint (s3)
//	NFSYNC_SOURCE_PATH_STYLE         source.path_style (s3; true/false)
//	NFSYNC_SOURCE_PROFILE            source.profile (s3)
//	NFSYNC_SOURCE_CONSUL_TOKEN_FILE  source.consul.token_file
//	NFSYNC_SOURCE_CONSUL_CA_FILE     source.consul.ca_file
//	NFSYNC_SOURCE_CONSUL_DATACENTER  source.consul.datacenter
//	NFSYNC_TRIGGER_TYPE              trigger.type ("static" | "pull" | "watch")
//	NFSYNC_TRIGGER_INTERVAL          trigger.interval (Go duration)
//	NFSYNC_TRIGGER_JITTER_PERCENT    trigger.jitter_percent (integer)
//	NFSYNC_PUBLIC_KEYS               signing.public_keys, "id:base64[,id:base64...]"
//	NFSYNC_SAFE_LIST                 safe_list entries, see ParseSafeListSpec
//	NFSYNC_ALLOW_FAIL_OPEN           allow_fail_open (true/false)
//	NFSYNC_DEFAULT_INBOUND           default_inbound ("drop" | "accept")
//	NFSYNC_STATE_DIR                 state_dir
//	NFSYNC_TABLE_NAME                table_name
//	NFSYNC_LISTEN                    listen ("host:port")
//	NFSYNC_DRIFT_CHECK_INTERVAL      drift_check_interval (Go duration)
//	NFSYNC_ALLOWLIST_SHRINK_PERCENT  allowlist_shrink_percent (integer)
//	NFSYNC_FORCE_VERSION             force_version (true/false)
//	NFSYNC_ROLLBACK_WINDOW           rollback.window (Go duration; "0s" disables)
//	NFSYNC_ROLLBACK_CHECK_INTERVAL   rollback.check_interval (Go duration)
//	NFSYNC_ROLLBACK_COMMAND          rollback.command: a JSON array of strings
//	                                 ('["/usr/bin/curl","-fsS","http://..."]'),
//	                                 or whitespace-separated words
//	NFSYNC_ROLLBACK_COMMAND_TIMEOUT  rollback.command_timeout (Go duration)
//	NFSYNC_ROLLBACK_ON_LIST_CHANGES  rollback.on_list_changes (true/false)
//	NFSYNC_LOG_FORMAT                log.format ("text" or "json")
//	NFSYNC_LOG_DROPS_ENABLED         log.drops.enabled (true/false)
//	NFSYNC_LOG_DROPS_NFLOG_GROUP     log.drops.nflog_group (0-65535)
//	NFSYNC_LOG_DROPS_RATE_PER_SECOND log.drops.rate_per_second (integer)
//	NFSYNC_LOG_DROPS_BURST           log.drops.burst (integer)
//	NFSYNC_LOG_DROPS_DEFAULT_INBOUND log.drops.default_inbound (true/false)
//	NFSYNC_LOG_DROPS_MAX_EVENTS_PER_SECOND
//	                                 log.drops.max_events_per_second (integer)
//	NFSYNC_REVOCATION_ENABLED        revocation.enabled (true/false)
//	NFSYNC_REVOCATION_METHODS        revocation.methods, comma-separated
//	                                 ("rules,conntrack,sockets,proxy")
//	NFSYNC_REVOCATION_MAX_CONNTRACK_PERCENT
//	                                 revocation.max_conntrack_percent (0-100)
//	NFSYNC_PROXY_CHECK_TIMEOUT       proxy.check_timeout (Go duration)
//	NFSYNC_PROXY_HANDOFF_DIR         proxy.handoff_dir
//	NFSYNC_PROXY_STATUS_DIR          proxy.status_dir
//	NFSYNC_PROXY_MAX_CONNECTIONS     proxy.max_connections (integer; 0 = automatic)
//	NFSYNC_PROXY_LOG_CONNECTIONS     proxy.log_connections ("all", "denied", "none")
//	NFSYNC_PROXY_LOG_RATE            proxy.log_rate (integer)
//
// NFSYNC_PROXY_HAPROXY_BIN, NFSYNC_PROXY_RELOAD_COMMAND and
// NFSYNC_PROXY_CONFIG_DIR were removed with HAProxy and are rejected.
//
// An empty variable counts as unset. The consul source also reads the
// standard Consul variables CONSUL_HTTP_TOKEN, CONSUL_HTTP_TOKEN_FILE and
// CONSUL_CACERT when it is opened (they are not part of the config).
func LoadAgentConfig(path string, env map[string]string, flags AgentFlags) (*AgentConfig, error) {
	cfg := &AgentConfig{}
	var safe []safeOrigin

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		fc, err := ParseAgentConfig(data)
		if err != nil {
			return nil, prefixErr(path, err)
		}
		for i, e := range fc.SafeList {
			safe = append(safe, safeOrigin{e, path + ": " + joinIndex("safe_list", i)})
		}
		fc.SafeList = nil
		*cfg = *fc
	}

	var errs Errors
	envSafe := applyEnv(cfg, env, &errs)
	flagSafe := applyFlags(cfg, flags, &errs)
	if len(errs) > 0 {
		return nil, errs
	}
	safe = append(safe, envSafe...)
	safe = append(safe, flagSafe...)

	merged, err := mergeSafeList(safe)
	if err != nil {
		return nil, err
	}
	cfg.SafeList = merged

	ApplyAgentDefaults(cfg)
	if err := ValidateAgentConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParseAgentConfig strictly decodes an agent config file (one layer; no
// defaults applied, no cross-field validation).
func ParseAgentConfig(data []byte) (*AgentConfig, error) {
	var c AgentConfig
	w := &walker{partial: map[reflect.Type]bool{
		reflectTypeOfAgent:               true,
		reflect.TypeFor[SourceConfig]():  true,
		reflect.TypeFor[SigningConfig](): true,
	}, removed: removedAgentKeys}
	if err := decodeStrict(data, &c, w); err != nil {
		return nil, err
	}
	return &c, nil
}

func prefixErr(prefix string, err error) error {
	switch e := err.(type) {
	case Errors:
		out := make(Errors, len(e))
		for i, fe := range e {
			out[i] = &FieldError{Path: prefix + ": " + fe.Path, Msg: fe.Msg, Err: fe.Err}
		}
		return out
	case *FieldError:
		return &FieldError{Path: prefix + ": " + e.Path, Msg: e.Msg, Err: e.Err}
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

type safeOrigin struct {
	e   SafeEntry
	loc string
}

func applyEnv(c *AgentConfig, env map[string]string, errs *Errors) []safeOrigin {
	get := func(k string) (string, bool) {
		v := strings.TrimSpace(env[k])
		return v, v != ""
	}
	loc := func(k string) string { return "env " + k }
	str := func(k string, dst *string) {
		if v, ok := get(k); ok {
			*dst = v
		}
	}
	dur := func(k string, dst **Duration) {
		if v, ok := get(k); ok {
			d, err := time.ParseDuration(v)
			if err != nil || d < 0 {
				errs.addf(loc(k), nil, "invalid duration %q", v)
				return
			}
			*dst = &Duration{d}
		}
	}
	integer := func(k string, dst **int) {
		if v, ok := get(k); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				errs.addf(loc(k), nil, "invalid integer %q", v)
				return
			}
			*dst = &n
		}
	}
	boolean := func(k string, dst *bool) {
		if v, ok := get(k); ok {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs.addf(loc(k), nil, "invalid boolean %q (use true or false)", v)
				return
			}
			*dst = b
		}
	}

	str("NFSYNC_ENVIRONMENT", &c.Environment)
	str("NFSYNC_MODE", &c.Mode)
	str("NFSYNC_BACKEND", &c.Backend)
	str("NFSYNC_SOURCE_TYPE", &c.Source.Type)
	str("NFSYNC_SOURCE_URL", &c.Source.URL)
	str("NFSYNC_SOURCE_MANIFEST", &c.Source.Manifest)
	dur("NFSYNC_SOURCE_TIMEOUT", &c.Source.Timeout)
	str("NFSYNC_SOURCE_REGION", &c.Source.Region)
	str("NFSYNC_SOURCE_ENDPOINT", &c.Source.Endpoint)
	boolean("NFSYNC_SOURCE_PATH_STYLE", &c.Source.PathStyle)
	str("NFSYNC_SOURCE_PROFILE", &c.Source.Profile)
	str("NFSYNC_SOURCE_CONSUL_TOKEN_FILE", &c.Source.Consul.TokenFile)
	str("NFSYNC_SOURCE_CONSUL_CA_FILE", &c.Source.Consul.CAFile)
	str("NFSYNC_SOURCE_CONSUL_DATACENTER", &c.Source.Consul.Datacenter)
	str("NFSYNC_TRIGGER_TYPE", &c.Trigger.Type)
	dur("NFSYNC_TRIGGER_INTERVAL", &c.Trigger.Interval)
	integer("NFSYNC_TRIGGER_JITTER_PERCENT", &c.Trigger.JitterPercent)
	boolean("NFSYNC_ALLOW_FAIL_OPEN", &c.AllowFailOpen)
	str("NFSYNC_DEFAULT_INBOUND", &c.DefaultInbound)
	str("NFSYNC_STATE_DIR", &c.StateDir)
	str("NFSYNC_TABLE_NAME", &c.TableName)
	str("NFSYNC_LISTEN", &c.Listen)
	dur("NFSYNC_DRIFT_CHECK_INTERVAL", &c.DriftCheckInterval)
	integer("NFSYNC_ALLOWLIST_SHRINK_PERCENT", &c.AllowlistShrinkPercent)
	boolean("NFSYNC_FORCE_VERSION", &c.ForceVersion)
	dur("NFSYNC_ROLLBACK_WINDOW", &c.Rollback.Window)
	dur("NFSYNC_ROLLBACK_CHECK_INTERVAL", &c.Rollback.CheckInterval)
	dur("NFSYNC_ROLLBACK_COMMAND_TIMEOUT", &c.Rollback.CommandTimeout)
	boolean("NFSYNC_ROLLBACK_ON_LIST_CHANGES", &c.Rollback.OnListChanges)
	str("NFSYNC_LOG_FORMAT", &c.Log.Format)
	boolean("NFSYNC_LOG_DROPS_ENABLED", &c.Log.Drops.Enabled)
	integer("NFSYNC_LOG_DROPS_NFLOG_GROUP", &c.Log.Drops.NFLOGGroup)
	integer("NFSYNC_LOG_DROPS_RATE_PER_SECOND", &c.Log.Drops.RatePerSecond)
	integer("NFSYNC_LOG_DROPS_BURST", &c.Log.Drops.Burst)
	boolean("NFSYNC_LOG_DROPS_DEFAULT_INBOUND", &c.Log.Drops.DefaultInbound)
	integer("NFSYNC_LOG_DROPS_MAX_EVENTS_PER_SECOND", &c.Log.Drops.MaxEventsPerSecond)
	if v, ok := get("NFSYNC_ROLLBACK_COMMAND"); ok {
		argv, err := parseCommandSpec(v)
		if err != nil {
			errs.add(loc("NFSYNC_ROLLBACK_COMMAND"), err.Error(), nil)
		} else {
			c.Rollback.Command = argv
		}
	}
	if v, ok := get("NFSYNC_REVOCATION_ENABLED"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs.addf(loc("NFSYNC_REVOCATION_ENABLED"), nil, "invalid boolean %q (use true or false)", v)
		} else {
			c.Revocation.Enabled = &b
		}
	}
	if v, ok := get("NFSYNC_REVOCATION_METHODS"); ok {
		c.Revocation.Methods = []string{}
		for _, m := range strings.Split(v, ",") {
			if m = strings.TrimSpace(m); m != "" {
				c.Revocation.Methods = append(c.Revocation.Methods, m)
			}
		}
	}
	integer("NFSYNC_REVOCATION_MAX_CONNTRACK_PERCENT", &c.Revocation.MaxConntrackPercent)
	dur("NFSYNC_PROXY_CHECK_TIMEOUT", &c.Proxy.CheckTimeout)
	str("NFSYNC_PROXY_HANDOFF_DIR", &c.Proxy.HandoffDir)
	str("NFSYNC_PROXY_STATUS_DIR", &c.Proxy.StatusDir)
	integer("NFSYNC_PROXY_MAX_CONNECTIONS", &c.Proxy.MaxConnections)
	str("NFSYNC_PROXY_LOG_CONNECTIONS", &c.Proxy.LogConnections)
	integer("NFSYNC_PROXY_LOG_RATE", &c.Proxy.LogRate)
	for _, k := range removedAgentEnv {
		if _, ok := get(k); ok {
			errs.add(loc(k), HAProxyRemoved, ErrRemoved)
		}
	}

	if v, ok := get("NFSYNC_PUBLIC_KEYS"); ok {
		keys, err := parsePublicKeySpecs(strings.Split(v, ","), loc("NFSYNC_PUBLIC_KEYS"))
		if err != nil {
			*errs = append(*errs, err...)
		} else {
			c.Signing.PublicKeys = keys
		}
	}
	var out []safeOrigin
	if v, ok := get("NFSYNC_SAFE_LIST"); ok {
		entries, err := ParseSafeListSpec(v)
		if err != nil {
			errs.add(loc("NFSYNC_SAFE_LIST"), err.Error(), nil)
		}
		for i, e := range entries {
			out = append(out, safeOrigin{e, joinIndex(loc("NFSYNC_SAFE_LIST"), i)})
		}
	}
	return out
}

func applyFlags(c *AgentConfig, f AgentFlags, errs *Errors) []safeOrigin {
	str := func(v string, dst *string) {
		if v != "" {
			*dst = v
		}
	}
	dur := func(v *time.Duration, dst **Duration, name string) {
		if v != nil {
			if *v < 0 {
				errs.add("flag "+name, "duration must not be negative", nil)
				return
			}
			*dst = &Duration{*v}
		}
	}
	str(f.Environment, &c.Environment)
	str(f.Mode, &c.Mode)
	str(f.Backend, &c.Backend)
	str(f.SourceType, &c.Source.Type)
	str(f.SourceURL, &c.Source.URL)
	str(f.SourceManifest, &c.Source.Manifest)
	dur(f.SourceTimeout, &c.Source.Timeout, "--source-timeout")
	str(f.SourceRegion, &c.Source.Region)
	str(f.SourceEndpoint, &c.Source.Endpoint)
	if f.SourcePathStyle != nil {
		c.Source.PathStyle = *f.SourcePathStyle
	}
	str(f.SourceProfile, &c.Source.Profile)
	str(f.SourceConsulTokenFile, &c.Source.Consul.TokenFile)
	str(f.SourceConsulCAFile, &c.Source.Consul.CAFile)
	str(f.SourceConsulDatacenter, &c.Source.Consul.Datacenter)
	str(f.TriggerType, &c.Trigger.Type)
	dur(f.TriggerInterval, &c.Trigger.Interval, "--interval")
	if f.JitterPercent != nil {
		c.Trigger.JitterPercent = new(*f.JitterPercent)
	}
	str(f.DefaultInbound, &c.DefaultInbound)
	str(f.StateDir, &c.StateDir)
	str(f.TableName, &c.TableName)
	str(f.Listen, &c.Listen)
	dur(f.DriftCheckInterval, &c.DriftCheckInterval, "--drift-check-interval")
	if f.AllowlistShrinkPercent != nil {
		c.AllowlistShrinkPercent = new(*f.AllowlistShrinkPercent)
	}
	if f.AllowFailOpen != nil {
		c.AllowFailOpen = *f.AllowFailOpen
	}
	if f.ForceVersion != nil {
		c.ForceVersion = *f.ForceVersion
	}
	if f.RollbackOnListChanges != nil {
		c.Rollback.OnListChanges = *f.RollbackOnListChanges
	}
	str(f.LogFormat, &c.Log.Format)
	if f.LogDropsEnabled != nil {
		c.Log.Drops.Enabled = *f.LogDropsEnabled
	}
	if f.LogDropsDefault != nil {
		c.Log.Drops.DefaultInbound = *f.LogDropsDefault
	}
	for _, p := range []struct{ src, dst **int }{
		{&f.LogDropsNFLOGGroup, &c.Log.Drops.NFLOGGroup}, {&f.LogDropsRate, &c.Log.Drops.RatePerSecond},
		{&f.LogDropsBurst, &c.Log.Drops.Burst}, {&f.LogDropsMaxEvents, &c.Log.Drops.MaxEventsPerSecond},
	} {
		if *p.src != nil {
			*p.dst = new(**p.src)
		}
	}
	dur(f.RollbackWindow, &c.Rollback.Window, "--rollback-window")
	dur(f.RollbackCheckInterval, &c.Rollback.CheckInterval, "--rollback-check-interval")
	dur(f.RollbackCommandTimeout, &c.Rollback.CommandTimeout, "--rollback-command-timeout")
	if f.RevocationEnabled != nil {
		c.Revocation.Enabled = new(*f.RevocationEnabled)
	}
	if f.RevocationMethods != "" {
		c.Revocation.Methods = []string{}
		for _, m := range strings.Split(f.RevocationMethods, ",") {
			if m = strings.TrimSpace(m); m != "" {
				c.Revocation.Methods = append(c.Revocation.Methods, m)
			}
		}
	}
	if f.RevocationMaxConntrackPercent != nil {
		c.Revocation.MaxConntrackPercent = new(*f.RevocationMaxConntrackPercent)
	}
	dur(f.ProxyCheckTimeout, &c.Proxy.CheckTimeout, "--proxy-check-timeout")
	str(f.ProxyHandoffDir, &c.Proxy.HandoffDir)
	str(f.ProxyStatusDir, &c.Proxy.StatusDir)
	str(f.ProxyLogConnections, &c.Proxy.LogConnections)
	if f.ProxyMaxConnections != nil {
		c.Proxy.MaxConnections = new(*f.ProxyMaxConnections)
	}
	if f.ProxyLogRate != nil {
		c.Proxy.LogRate = new(*f.ProxyLogRate)
	}
	if f.RollbackCommand != "" {
		argv, err := parseCommandSpec(f.RollbackCommand)
		if err != nil {
			errs.add("flag --rollback-command", err.Error(), nil)
		} else {
			c.Rollback.Command = argv
		}
	}
	if len(f.PublicKeys) > 0 {
		keys, err := parsePublicKeySpecs(f.PublicKeys, "flag --public-key")
		if err != nil {
			*errs = append(*errs, err...)
		} else {
			c.Signing.PublicKeys = keys
		}
	}
	var out []safeOrigin
	n := 0
	for _, spec := range f.SafeList {
		entries, err := ParseSafeListSpec(spec)
		if err != nil {
			errs.add("flag --safe-list", err.Error(), nil)
			continue
		}
		for _, e := range entries {
			out = append(out, safeOrigin{e, joinIndex("flag --safe-list", n)})
			n++
		}
	}
	return out
}

func parsePublicKeySpecs(specs []string, loc string) ([]PublicKey, Errors) {
	var keys []PublicKey
	var errs Errors
	for i, s := range specs {
		id, key, ok := strings.Cut(strings.TrimSpace(s), ":")
		if !ok || id == "" || key == "" {
			errs.addf(joinIndex(loc, i), nil, "public key must be \"key_id:base64\", got %q", s)
			continue
		}
		keys = append(keys, PublicKey{KeyID: id, PublicKey: key})
	}
	return keys, errs
}

// ParseSafeListSpec parses safe-list entries in the compact form used by
// NFSYNC_SAFE_LIST and --safe-list:
//
//	name:proto:ports:sources[;name:proto:ports:sources...]
//
// proto is "tcp", "udp" or empty (both). ports is a comma-separated list of
// ports or "from-to" ranges, or empty (all ports). sources is a
// comma-separated list of IPs or CIDRs; since it is the last field it may
// contain colons (IPv6). Whitespace around fields is ignored. Examples:
//
//	ssh:tcp:22:10.0.0.0/8,2001:db8::/32
//	health:tcp:80,443:192.0.2.0/24;mgmt:::198.51.100.7
//
// Entries are returned as parsed; validation and canonicalization happen
// in ValidateAgentConfig.
func ParseSafeListSpec(spec string) ([]SafeEntry, error) {
	var out []SafeEntry
	for i, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.SplitN(part, ":", 4)
		if len(f) != 4 {
			return nil, fmt.Errorf("entry %d %q: want name:proto:ports:sources", i, part)
		}
		e := SafeEntry{Name: strings.TrimSpace(f[0]), Proto: strings.TrimSpace(f[1])}
		if p := strings.TrimSpace(f[2]); p != "" {
			for _, ps := range strings.Split(p, ",") {
				r, err := ParsePortRange(ps)
				if err != nil {
					return nil, fmt.Errorf("entry %d %q: %v", i, part, err)
				}
				e.Ports = append(e.Ports, r)
			}
		}
		for _, s := range strings.Split(f[3], ",") {
			if s = strings.TrimSpace(s); s != "" {
				e.Sources = append(e.Sources, s)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// mergeSafeList validates and canonicalizes each entry at its origin and
// merges them (see LoadAgentConfig for the rules).
func mergeSafeList(in []safeOrigin) ([]SafeEntry, error) {
	var errs Errors
	var out []SafeEntry
	where := map[string]int{} // name -> index into out
	locs := map[string]string{}
	for _, so := range in {
		e := so.e
		if !validateSafeEntry(&e, so.loc, &errs) {
			continue
		}
		if j, dup := where[e.Name]; dup {
			if safeEntryEqual(out[j], e) {
				continue
			}
			errs.addf(so.loc, nil, "safe-list entry %q conflicts with the entry of the same name at %s; use distinct names", e.Name, locs[e.Name])
			continue
		}
		where[e.Name] = len(out)
		locs[e.Name] = so.loc
		out = append(out, e)
	}
	return out, errs.err()
}

func safeEntryEqual(a, b SafeEntry) bool {
	return a.Name == b.Name && a.Proto == b.Proto && slices.Equal(a.Ports, b.Ports) && slices.Equal(a.Sources, b.Sources)
}

// validateSafeEntry checks e and canonicalizes its sources in place: a bare
// IP becomes a /32 or /128 prefix. A prefix with host bits set (e.g.
// "10.0.0.1/8") is rejected rather than silently widened or narrowed,
// because the intent of a guardrail typo is ambiguous.
func validateSafeEntry(e *SafeEntry, loc string, errs *Errors) bool {
	n := len(*errs)
	if !nameRE.MatchString(e.Name) {
		errs.addf(loc+".name", nil, "invalid name %q: must match %s", e.Name, NamePattern)
	}
	switch e.Proto {
	case "", "tcp", "udp":
	default:
		errs.addf(loc+".proto", nil, "invalid proto %q: must be \"tcp\", \"udp\" or empty (both)", e.Proto)
	}
	for i, r := range e.Ports {
		if r.From == 0 || r.To < r.From {
			errs.addf(joinIndex(loc+".ports", i), nil, "invalid port range %s", r)
		}
	}
	if len(e.Sources) == 0 {
		errs.add(loc+".sources", "at least one source IP or CIDR is required", nil)
	}
	srcs := make([]string, 0, len(e.Sources))
	for i, s := range e.Sources {
		p, err := canonicalPrefix(s)
		if err != nil {
			errs.add(joinIndex(loc+".sources", i), err.Error(), nil)
			continue
		}
		srcs = append(srcs, p.String())
	}
	if len(*errs) > n {
		return false
	}
	e.Sources = srcs
	return true
}

// canonicalPrefix parses an IP or CIDR. IPs become single-address prefixes;
// prefixes must be masked (no host bits set).
func canonicalPrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: zones are not allowed", s)
		}
		if p.Masked() != p {
			return netip.Prefix{}, fmt.Errorf("CIDR %q has host bits set; did you mean %s?", s, p.Masked())
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", s)
	}
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: zones are not allowed", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ApplyAgentDefaults fills unset fields with the defaults of spec 4.1/D7.
// An empty source.type is inferred from source.url: "http://" or "https://"
// gives "http", "s3://" gives "s3", "consul://" or "consul+https://" gives
// "consul", anything else (a path or "file://") gives "file".
func ApplyAgentDefaults(c *AgentConfig) {
	def := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	defDur := func(dst **Duration, v time.Duration) {
		if *dst == nil {
			*dst = &Duration{v}
		}
	}
	defInt := func(dst **int, v int) {
		if *dst == nil {
			*dst = new(v)
		}
	}
	def(&c.Mode, ModeFilter)
	def(&c.Backend, DefaultBackend)
	def(&c.DefaultInbound, InboundDrop)
	def(&c.StateDir, DefaultStateDir)
	def(&c.TableName, DefaultTableName)
	def(&c.Listen, DefaultListen)
	defDur(&c.DriftCheckInterval, DefaultDriftCheckInterval)
	defInt(&c.AllowlistShrinkPercent, DefaultAllowlistShrinkPercent)
	defDur(&c.Rollback.Window, DefaultRollbackWindow)
	defDur(&c.Rollback.CheckInterval, DefaultRollbackCheckInterval)
	defDur(&c.Rollback.CommandTimeout, DefaultRollbackCommandTimeout)
	if c.Revocation.Enabled == nil {
		c.Revocation.Enabled = new(true)
	}
	if c.Revocation.Methods == nil {
		c.Revocation.Methods = slices.Clone(AllRevocationMethods)
	}
	defInt(&c.Revocation.MaxConntrackPercent, DefaultMaxConntrackPercent)
	defDur(&c.Proxy.CheckTimeout, DefaultProxyCheckTimeout)
	def(&c.Proxy.HandoffDir, DefaultProxyHandoffDir)
	def(&c.Proxy.StatusDir, DefaultProxyStatusDir)
	defInt(&c.Proxy.MaxConnections, 0)
	def(&c.Proxy.LogConnections, DefaultProxyLogConnections)
	defInt(&c.Proxy.LogRate, DefaultProxyLogRate)
	def(&c.Log.Format, LogFormatText)
	defInt(&c.Log.Drops.NFLOGGroup, DefaultNFLOGGroup)
	defInt(&c.Log.Drops.RatePerSecond, DefaultDropLogRate)
	defInt(&c.Log.Drops.Burst, DefaultDropLogBurst)
	defInt(&c.Log.Drops.MaxEventsPerSecond, DefaultDropLogMaxEvents)

	if c.Source.Type == "" && c.Source.URL != "" {
		u := strings.ToLower(c.Source.URL)
		switch {
		case strings.HasPrefix(u, "http://"), strings.HasPrefix(u, "https://"):
			c.Source.Type = SourceHTTP
		case strings.HasPrefix(u, "s3://"):
			c.Source.Type = SourceS3
		case IsConsulURL(u):
			c.Source.Type = SourceConsul
		default:
			c.Source.Type = SourceFile
		}
	}
	def(&c.Source.Manifest, DefaultManifestName)
	defDur(&c.Source.Timeout, DefaultSourceTimeout)

	def(&c.Trigger.Type, TriggerPull)
	if c.Trigger.Type == TriggerWatch {
		defDur(&c.Trigger.Interval, DefaultWatchInterval)
	}
	defDur(&c.Trigger.Interval, DefaultPullInterval)
	defInt(&c.Trigger.JitterPercent, DefaultJitterPercent)
}

// ValidateAgentConfig checks a fully resolved agent config (defaults
// applied). It canonicalizes safe-list sources in place. All problems are
// returned together, each located by JSON path.
func ValidateAgentConfig(c *AgentConfig) error {
	var errs Errors
	if strings.TrimSpace(c.Environment) == "" {
		errs.add("environment", "must not be empty (manifests are bound to an environment)", nil)
	}
	switch c.Mode {
	case ModeFilter, ModeProxy:
	default:
		errs.addf("mode", nil, "invalid mode %q: must be %q or %q", c.Mode, ModeFilter, ModeProxy)
	}
	// The proxy settings are checked in every mode (they have defaults), so
	// a broken value is found before the mode is switched to "proxy".
	validateProxyConfig(&c.Proxy, &errs)
	switch c.Backend {
	case BackendNftables:
	case BackendIptables:
		errs.add("backend", `"iptables" is `+ErrNotImplemented.Error(), ErrNotImplemented)
	default:
		errs.addf("backend", nil, "invalid backend %q: must be %q", c.Backend, BackendNftables)
	}

	switch c.Source.Type {
	case SourceFile, SourceHTTP, SourceS3, SourceConsul:
	case "":
		errs.add("source.type", "must be set (or inferable from source.url)", nil)
	default:
		errs.addf("source.type", nil, "invalid source type %q: must be %q, %q, %q or %q", c.Source.Type, SourceFile, SourceHTTP, SourceS3, SourceConsul)
	}
	if strings.TrimSpace(c.Source.URL) == "" {
		errs.add("source.url", "must not be empty", nil)
	} else {
		validateSourceURL(&c.Source, &errs)
	}
	validateS3Settings(&c.Source, &errs)
	validateConsulSettings(&c.Source, &errs)
	if m := c.Source.Manifest; m == "" || strings.ContainsAny(m, `/\`) || m == "." || m == ".." {
		errs.addf("source.manifest", nil, "must be a plain file name, got %q", m)
	}
	if c.Source.Timeout != nil && c.Source.Timeout.Duration <= 0 {
		errs.add("source.timeout", "must be positive", nil)
	}

	switch c.Trigger.Type {
	case TriggerStatic, TriggerPull:
	case TriggerWatch:
		// Only sources with blocking queries can be watched. Refusing the
		// config (rather than silently polling) keeps "watch" meaning
		// "changes arrive within seconds".
		if c.Source.Type != "" && c.Source.Type != SourceConsul {
			errs.addf("trigger.type", nil, "\"watch\" needs a source that supports blocking queries (source.type %q), not %q; use \"pull\"", SourceConsul, c.Source.Type)
		}
	default:
		errs.addf("trigger.type", nil, "invalid trigger %q: must be %q, %q or %q", c.Trigger.Type, TriggerStatic, TriggerPull, TriggerWatch)
	}
	if (c.Trigger.Type == TriggerPull || c.Trigger.Type == TriggerWatch) && (c.Trigger.Interval == nil || c.Trigger.Interval.Duration <= 0) {
		errs.addf("trigger.interval", nil, "must be positive for the %s trigger", c.Trigger.Type)
	}
	if j := c.Trigger.JitterPercent; j != nil && (*j < 0 || *j > 100) {
		errs.addf("trigger.jitter_percent", nil, "must be 0-100, got %d", *j)
	}

	if len(c.Signing.PublicKeys) == 0 {
		errs.add("signing.public_keys", "at least one trusted ed25519 public key is required", nil)
	}
	ids := map[string]bool{}
	for i, k := range c.Signing.PublicKeys {
		kp := joinIndex("signing.public_keys", i)
		if strings.TrimSpace(k.KeyID) == "" {
			errs.add(kp+".key_id", "must not be empty", nil)
		} else if ids[k.KeyID] {
			errs.addf(kp+".key_id", nil, "duplicate key_id %q", k.KeyID)
		}
		ids[k.KeyID] = true
		if _, err := DecodePublicKey(k); err != nil {
			errs.add(kp+".public_key", err.Error(), nil)
		}
	}

	names := map[string]bool{}
	for i := range c.SafeList {
		e := &c.SafeList[i]
		loc := joinIndex("safe_list", i)
		validateSafeEntry(e, loc, &errs)
		if names[e.Name] {
			errs.addf(loc+".name", nil, "duplicate safe-list name %q", e.Name)
		}
		names[e.Name] = true
	}

	switch c.DefaultInbound {
	case InboundDrop, InboundAccept:
	default:
		errs.addf("default_inbound", nil, "invalid value %q: must be %q or %q", c.DefaultInbound, InboundDrop, InboundAccept)
	}
	if !filepath.IsAbs(c.StateDir) {
		errs.addf("state_dir", nil, "must be an absolute path, got %q", c.StateDir)
	}
	if !nameRE.MatchString(c.TableName) {
		errs.addf("table_name", nil, "invalid table name %q: must match %s", c.TableName, NamePattern)
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil {
		errs.addf("listen", nil, "must be host:port, got %q", c.Listen)
	} else if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		errs.addf("listen", nil, "invalid port in %q", c.Listen)
	}
	if d := c.DriftCheckInterval; d != nil && d.Duration <= 0 {
		errs.add("drift_check_interval", "must be positive", nil)
	}
	if s := c.AllowlistShrinkPercent; s != nil && (*s < 0 || *s > 100) {
		errs.addf("allowlist_shrink_percent", nil, "must be 0-100 (0 disables the check), got %d", *s)
	}
	switch c.Log.Format {
	case LogFormatText, LogFormatJSON:
	default:
		errs.addf("log.format", nil, "invalid value %q: must be %q or %q", c.Log.Format, LogFormatText, LogFormatJSON)
	}
	if g := c.Log.Drops.NFLOGGroup; g != nil && (*g < 0 || *g > 65535) {
		errs.addf("log.drops.nflog_group", nil, "must be 0-65535, got %d", *g)
	}
	if r := c.Log.Drops.RatePerSecond; r != nil && (*r < 1 || *r > 10000) {
		errs.addf("log.drops.rate_per_second", nil, "must be 1-10000, got %d", *r)
	}
	if b := c.Log.Drops.Burst; b != nil && (*b < 1 || *b > 100000) {
		errs.addf("log.drops.burst", nil, "must be 1-100000, got %d", *b)
	}
	if m := c.Log.Drops.MaxEventsPerSecond; m != nil && *m < 1 {
		errs.addf("log.drops.max_events_per_second", nil, "must be at least 1, got %d", *m)
	}
	if d := c.Rollback.CheckInterval; d != nil && d.Duration <= 0 {
		errs.add("rollback.check_interval", "must be positive", nil)
	}
	if d := c.Rollback.CommandTimeout; d != nil && d.Duration <= 0 {
		errs.add("rollback.command_timeout", "must be positive", nil)
	}
	if cmd := c.Rollback.Command; cmd != nil {
		if len(cmd) == 0 || strings.TrimSpace(cmd[0]) == "" {
			errs.add("rollback.command", "must be a non-empty argv list whose first element is the program", nil)
		}
	}
	seenMethod := map[string]bool{}
	for i, m := range c.Revocation.Methods {
		mp := joinIndex("revocation.methods", i)
		switch m {
		case RevokeRules, RevokeConntrack, RevokeSockets, RevokeProxy:
		default:
			errs.addf(mp, nil, "invalid method %q: must be one of %q, %q, %q, %q", m, RevokeRules, RevokeConntrack, RevokeSockets, RevokeProxy)
			continue
		}
		if seenMethod[m] {
			errs.addf(mp, nil, "method %q listed twice", m)
		}
		seenMethod[m] = true
	}
	if p := c.Revocation.MaxConntrackPercent; p != nil && (*p < 0 || *p > 100) {
		errs.addf("revocation.max_conntrack_percent", nil, "must be 0-100 (0 disables the limit), got %d", *p)
	}
	return errs.err()
}

// validateProxyConfig checks the proxy block. It runs in every mode (the
// settings have defaults), so a broken value is found before the mode is
// switched to "proxy".
func validateProxyConfig(p *ProxyConfig, errs *Errors) {
	if d := p.CheckTimeout; d != nil && d.Duration <= 0 {
		errs.add("proxy.check_timeout", "must be positive", nil)
	}
	for _, d := range []struct{ path, v string }{{"proxy.handoff_dir", p.HandoffDir}, {"proxy.status_dir", p.StatusDir}} {
		if !filepath.IsAbs(d.v) || filepath.Clean(d.v) == "/" {
			errs.addf(d.path, nil, "must be an absolute path other than /, got %q", d.v)
		}
	}
	if filepath.IsAbs(p.HandoffDir) && filepath.Clean(p.HandoffDir) == filepath.Clean(p.StatusDir) {
		errs.add("proxy.status_dir", "must differ from proxy.handoff_dir (each directory is written by one side only)", nil)
	}
	if n := p.MaxConnections; n != nil && *n < 0 {
		errs.addf("proxy.max_connections", nil, "must not be negative (0: automatic), got %d", *n)
	}
	switch p.LogConnections {
	case ProxyLogAll, ProxyLogDenied, ProxyLogNone:
	default:
		errs.addf("proxy.log_connections", nil, "invalid value %q: must be %q, %q or %q", p.LogConnections, ProxyLogAll, ProxyLogDenied, ProxyLogNone)
	}
	if r := p.LogRate; r != nil && *r < 1 {
		errs.addf("proxy.log_rate", nil, "must be at least 1, got %d", *r)
	}
}

// parseCommandSpec parses NFSYNC_ROLLBACK_COMMAND: a JSON array of strings,
// or whitespace-separated words (no quoting; use the JSON form for
// arguments containing spaces).
func parseCommandSpec(v string) ([]string, error) {
	if strings.HasPrefix(v, "[") {
		var argv []string
		if err := json.Unmarshal([]byte(v), &argv); err != nil {
			return nil, fmt.Errorf("invalid JSON argv list: %v", err)
		}
		if len(argv) == 0 {
			return nil, fmt.Errorf("empty command")
		}
		return argv, nil
	}
	return strings.Fields(v), nil
}

// DecodePublicKey decodes a trusted key's base64 (standard encoding) value
// into an ed25519 public key.
func DecodePublicKey(k PublicKey) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.PublicKey))
	if err != nil {
		return nil, fmt.Errorf("not valid base64 (standard encoding)")
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key must be %d bytes, got %d", ed25519.PublicKeySize, len(b))
	}
	if sign.IsWeakPublicKey(b) {
		return nil, sign.ErrWeakKey
	}
	return ed25519.PublicKey(b), nil
}
