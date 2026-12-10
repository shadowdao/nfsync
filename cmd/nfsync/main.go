// Command nfsync keeps nftables IP allow/deny rulesets in sync across hosts
// from a signed, version-controlled source.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/shadowdao/nfsync/internal/droplog"
	"github.com/shadowdao/nfsync/internal/events"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/apply"
	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/apply/proxyhandoff"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/reconcile"
	"github.com/shadowdao/nfsync/internal/render"
	"github.com/shadowdao/nfsync/internal/report"
	"github.com/shadowdao/nfsync/internal/revoke"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/open"
	"github.com/shadowdao/nfsync/internal/state"
	"github.com/shadowdao/nfsync/internal/trigger"
)

var version = "dev"

const usage = `nfsync - sync nftables IP filtering from a signed source

Agent:
  nfsync run [--once] [--config /etc/nfsync/agent.json]   daemon (or one reconcile)
  nfsync proxy [--listen ADDR] [--handoff-dir DIR]        built-in proxy (nfsync-proxy.service, proxy mode)
  nfsync proxy reload --pid PID                           zero-downtime upgrade of a running proxy
  nfsync proxy server drain|ready BACKEND SERVER          take a server out of rotation, or back
  nfsync apply-baseline [--config ...]                    last-known-good, else baseline + safe list
  nfsync seed-state [--config ...]                        fetch + verify into state_dir only (image builds)
  nfsync status [--listen 127.0.0.1:9180]                 query the local agent
  nfsync healthcheck [--live] [--listen 127.0.0.1:9180]   exit 0 iff /healthz is 200 (--live: agent answers)
  nfsync delete-table [--table-name nfsync] [--force]     remove the agent's table (uninstall; stop the agent first)

Authoring:
  nfsync validate [--strict] <config.json>                offline manifest validation
  nfsync render [--config ...] [--proxy] <config.json>    print the nft ruleset or the proxy's config.json (dry run)
  nfsync keygen --key-id ID --out FILE                    new ed25519 signing key
  nfsync sign --key FILE <config.json>                    write <config.json>.sig
  nfsync hash <list-file>...                              sha256 of list files

CI:
  nfsync build <project-dir> --out DIR [--sign-key FILE]   normalize lists, write config.json (+ .sig)
  nfsync diff <old> <new> [--format text|markdown|json]   compare two releases (dirs or source URLs)
  nfsync publish <release-dir> --dest URL [--dry-run]     verify, upload lists, sig, manifest
  nfsync schema [--agent]                                 print the JSON Schema
  nfsync version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "proxy":
		err = cmdProxy(args)
	case "apply-baseline":
		err = cmdApplyBaseline(args)
	case "seed-state":
		err = cmdSeedState(args)
	case "status":
		err = cmdStatus(args)
	case "healthcheck":
		err = cmdHealthcheck(args)
	case "delete-table":
		err = cmdDeleteTable(args)
	case "validate":
		err = cmdValidate(args)
	case "render":
		err = cmdRender(args)
	case "keygen":
		err = cmdKeygen(args)
	case "sign":
		err = cmdSign(args)
	case "build":
		err = cmdBuild(args)
	case "diff":
		err = cmdDiff(args)
	case "publish":
		err = cmdPublish(args)
	case "hash":
		err = cmdHash(args)
	case "schema":
		err = cmdSchema(args)
	case "version", "--version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "nfsync: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nfsync %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

// agentFlags registers the agent-config flags shared by run, apply-baseline
// and render, and returns a function producing config.AgentFlags.
func agentFlags(fs *flag.FlagSet) (cfgPath *string, get func() config.AgentFlags) {
	cfgPath = fs.String("config", config.DefaultConfigPath, "agent config file")
	var f config.AgentFlags
	fs.StringVar(&f.Environment, "environment", "", "environment name (must match the manifest)")
	fs.StringVar(&f.Mode, "mode", "", "agent mode: filter|proxy (proxy: also hand the manifest's proxy stanza over to nfsync proxy)")
	fs.StringVar(&f.Backend, "backend", "", "firewall backend (nftables)")
	fs.StringVar(&f.SourceType, "source-type", "", "file|http|s3|consul (default: inferred from --source-url)")
	fs.StringVar(&f.SourceURL, "source-url", "", "config source base URL or directory")
	fs.StringVar(&f.SourceManifest, "source-manifest", "", "manifest file name (default config.json)")
	fs.StringVar(&f.SourceRegion, "source-region", "", "s3 source region")
	fs.StringVar(&f.SourceEndpoint, "source-endpoint", "", "s3 endpoint override (R2, MinIO)")
	fs.StringVar(&f.SourceProfile, "source-profile", "", "AWS shared-config profile for the s3 source")
	fs.StringVar(&f.SourceConsulTokenFile, "source-consul-token-file", "", "consul ACL token file (default: CONSUL_HTTP_TOKEN_FILE, CONSUL_HTTP_TOKEN)")
	fs.StringVar(&f.SourceConsulCAFile, "source-consul-ca-file", "", "consul+https CA bundle (default: CONSUL_CACERT, system roots)")
	fs.StringVar(&f.SourceConsulDatacenter, "source-consul-datacenter", "", "consul datacenter to query")
	fs.StringVar(&f.TriggerType, "trigger", "", "pull|static|watch (watch: consul source)")
	fs.StringVar(&f.DefaultInbound, "default-inbound", "", "drop|accept")
	fs.StringVar(&f.StateDir, "state-dir", "", "state directory")
	fs.StringVar(&f.TableName, "table-name", "", "nftables table to own")
	fs.StringVar(&f.Listen, "listen", "", "status listen address")
	fs.StringVar(&f.RollbackCommand, "rollback-command", "", "self-check command after structural changes (JSON array or words)")
	fs.StringVar(&f.RevocationMethods, "revocation-methods", "", "allowed revocation methods: rules,conntrack,sockets,proxy")
	fs.StringVar(&f.LogFormat, "log-format", "", "log format: text or json (default text)")
	var logDrops, logDropsDefault optBool
	fs.Var(&logDrops, "log-drops-enabled", "log dropped packets as drop events (true|false)")
	fs.Var(&logDropsDefault, "log-drops-default-inbound", "also log the final default_inbound drop (true|false)")
	var nflogGroup, dropRate, dropBurst, dropMax optInt
	fs.Var(&nflogGroup, "log-drops-nflog-group", "NFLOG group for drop logging (default 2710)")
	fs.Var(&dropRate, "log-drops-rate-per-second", "logged packets per second per drop rule (default 5)")
	fs.Var(&dropBurst, "log-drops-burst", "burst of logged packets per drop rule (default 10)")
	fs.Var(&dropMax, "log-drops-max-events-per-second", "cap on drop events across all rules (default 50)")
	fs.StringVar(&f.ProxyHandoffDir, "proxy-handoff-dir", "", "proxy mode: directory the agent writes the proxy's config.json to (default "+config.DefaultProxyHandoffDir+")")
	fs.StringVar(&f.ProxyStatusDir, "proxy-status-dir", "", "proxy mode: directory the proxy writes status.json to (default "+config.DefaultProxyStatusDir+")")
	fs.StringVar(&f.ProxyLogConnections, "proxy-log-connections", "", "proxy mode: connection events: all|denied|none (default all)")
	var proxyMaxConns, proxyLogRate optInt
	fs.Var(&proxyMaxConns, "proxy-max-connections", "proxy mode: global connection limit (default 0: automatic)")
	fs.Var(&proxyLogRate, "proxy-log-rate", "proxy mode: maximum connection events per second (default 1000)")
	// Removed with HAProxy (0.3.0): rejected with an explanation rather
	// than "flag provided but not defined".
	for _, name := range []string{"proxy-haproxy-bin", "proxy-config-dir", "proxy-reload-command"} {
		fs.Func(name, "removed: HAProxy is no longer used", func(string) error {
			return errors.New(config.HAProxyRemoved)
		})
	}
	var pathStyle, failOpen, force, revoke, rbLists optBool
	fs.Var(&rbLists, "rollback-on-list-changes", "also self-check (and roll back) list-only changes (true|false)")
	fs.Var(&revoke, "revocation-enabled", "kill established flows of newly blocked addresses (true|false)")
	fs.Var(&pathStyle, "source-path-style", "s3 path-style addressing (true|false)")
	fs.Var(&failOpen, "allow-fail-open", "honor on_failure: open from the manifest (true|false)")
	fs.Var(&force, "force-version", "allow applying a lower manifest version (true|false)")
	var srcTimeout, interval, drift, rbWindow, rbInterval, rbCmdTimeout, proxyTimeout optDuration
	fs.Var(&proxyTimeout, "proxy-check-timeout", "proxy mode: how long to wait for the proxy to acknowledge a new config (default 10s)")
	fs.Var(&srcTimeout, "source-timeout", "per-fetch timeout (e.g. 30s)")
	fs.Var(&interval, "interval", "pull interval (e.g. 60s); watch: max time between reconciles (default 5m)")
	fs.Var(&drift, "drift-check-interval", "kernel table drift check interval")
	fs.Var(&rbWindow, "rollback-window", "self-check window after structural changes (0s disables)")
	fs.Var(&rbInterval, "rollback-check-interval", "time between self-checks in the window")
	fs.Var(&rbCmdTimeout, "rollback-command-timeout", "timeout for each --rollback-command run")
	var jitter, shrink, ctPercent optInt
	fs.Var(&ctPercent, "revocation-max-conntrack-percent", "skip kills above this share of the conntrack table (0 disables)")
	fs.Var(&jitter, "jitter-percent", "pull interval jitter in percent")
	fs.Var(&shrink, "allowlist-shrink-percent", "reject allow lists shrinking by more than this percent (0 disables)")
	var keys, safe multiFlag
	fs.Var(&keys, "public-key", "trusted key as key_id:base64 (repeatable)")
	fs.Var(&safe, "safe-list", "safe-list entry name:proto:ports:sources (repeatable)")
	return cfgPath, func() config.AgentFlags {
		out := f
		out.SourcePathStyle, out.AllowFailOpen, out.ForceVersion = pathStyle.p, failOpen.p, force.p
		out.SourceTimeout, out.TriggerInterval, out.DriftCheckInterval = srcTimeout.p, interval.p, drift.p
		out.RollbackWindow, out.RollbackCheckInterval, out.RollbackCommandTimeout = rbWindow.p, rbInterval.p, rbCmdTimeout.p
		out.JitterPercent, out.AllowlistShrinkPercent = jitter.p, shrink.p
		out.RevocationEnabled, out.RevocationMaxConntrackPercent = revoke.p, ctPercent.p
		out.ProxyCheckTimeout, out.ProxyMaxConnections, out.ProxyLogRate = proxyTimeout.p, proxyMaxConns.p, proxyLogRate.p
		out.RollbackOnListChanges = rbLists.p
		out.LogDropsEnabled, out.LogDropsDefault = logDrops.p, logDropsDefault.p
		out.LogDropsNFLOGGroup, out.LogDropsRate, out.LogDropsBurst, out.LogDropsMaxEvents = nflogGroup.p, dropRate.p, dropBurst.p, dropMax.p
		out.PublicKeys, out.SafeList = keys, safe
		return out
	}
}

// optDuration is a duration flag that records whether it was set.
type optDuration struct{ p *time.Duration }

func (o *optDuration) String() string {
	if o.p == nil {
		return ""
	}
	return o.p.String()
}
func (o *optDuration) Set(v string) error {
	d, err := time.ParseDuration(v)
	if err != nil {
		return err
	}
	o.p = &d
	return nil
}

// optInt is an int flag that records whether it was set.
type optInt struct{ p *int }

func (o *optInt) String() string {
	if o.p == nil {
		return ""
	}
	return strconv.Itoa(*o.p)
}
func (o *optInt) Set(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return err
	}
	o.p = &n
	return nil
}

// optBool is a bool flag that records whether it was set.
type optBool struct{ p *bool }

func (o *optBool) String() string {
	if o.p == nil {
		return ""
	}
	return strconv.FormatBool(*o.p)
}
func (o *optBool) Set(v string) error {
	b, err := strconv.ParseBool(v)
	if err != nil {
		return err
	}
	o.p = &b
	return nil
}
func (o *optBool) IsBoolFlag() bool { return true }

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func environ() map[string]string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(k, "NFSYNC_") {
			env[k] = v
		}
	}
	return env
}

// loadConfig loads the agent config. A missing default config file is
// tolerated so that env/flags alone can configure the agent.
func loadConfig(path string, flags config.AgentFlags) (*config.AgentConfig, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) && path == config.DefaultConfigPath {
		path = ""
	}
	return config.LoadAgentConfig(path, environ(), flags)
}

// newLogger returns the agent's logger in the configured format
// (log.format: "text" or "json").
func newLogger(cfg *config.AgentConfig) *slog.Logger {
	o := &slog.HandlerOptions{Level: slog.LevelInfo}
	if cfg != nil && cfg.Log.Format == config.LogFormatJSON {
		return slog.New(slog.NewJSONHandler(os.Stderr, o))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, o))
}

// buildAgent assembles the reconcile agent from the config.
// mods may adjust the dependencies before the agent is created.
func buildAgent(cfg *config.AgentConfig, log *slog.Logger, withSource bool, mods ...func(*reconcile.Deps)) (*reconcile.Agent, *report.Reporter, error) {
	var keys []sign.Key
	for _, k := range cfg.Signing.PublicKeys {
		key, err := sign.ParseKey(k.KeyID, k.PublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("signing key %q: %w", k.KeyID, err)
		}
		keys = append(keys, key)
	}
	verifier, err := sign.NewVerifier(keys)
	if err != nil {
		return nil, nil, err
	}
	store, err := state.Open(cfg.StateDir)
	if err != nil {
		return nil, nil, err
	}
	app, err := newApplier(cfg)
	if err != nil {
		return nil, nil, err
	}
	var src source.Source
	var listSource func(context.Context, string) (source.Source, error)
	if withSource {
		cache, err := open.NewCache(context.Background(), cfg.Source, open.Options{UserAgent: "nfsync/" + version})
		if err != nil {
			return nil, nil, err
		}
		src = cache.Main()
		listSource = cache.For
	}
	rep := report.New(version)
	deps := reconcile.Deps{Config: cfg, Source: src, ListSource: listSource, Applier: app,
		Store: store, Verifier: verifier, Reporter: rep, Log: log}
	for _, m := range mods {
		m(&deps)
	}
	a := reconcile.New(deps)
	return a, rep, nil
}

// newProxyApplier returns the proxy handoff applier for mode "proxy", or
// nil.
func newProxyApplier(cfg *config.AgentConfig, log *slog.Logger) (reconcile.ProxyApplier, error) {
	if cfg.Mode != config.ModeProxy {
		return nil, nil
	}
	timeout := config.DefaultProxyCheckTimeout
	if cfg.Proxy.CheckTimeout != nil {
		timeout = cfg.Proxy.CheckTimeout.Duration
	}
	return proxyhandoff.New(proxyhandoff.Options{HandoffDir: cfg.Proxy.HandoffDir, StatusDir: cfg.Proxy.StatusDir,
		CheckTimeout: timeout, Log: log})
}

func newApplier(cfg *config.AgentConfig) (apply.Applier, error) {
	switch cfg.Backend {
	case "", config.BackendNftables:
		return nftables.New(nftables.Options{Table: cfg.TableName, TextRenderer: render.Text})
	default:
		return nil, fmt.Errorf("backend %q: %w", cfg.Backend, config.ErrNotImplemented)
	}
}

// ---------------------------------------------------------------------------

func cmdApplyBaseline(args []string) error {
	fs := flag.NewFlagSet("apply-baseline", flag.ExitOnError)
	cfgPath, get := agentFlags(fs)
	noLKG := fs.Bool("baseline-only", false, "ignore last-known-good")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath, get())
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	a, _, err := buildAgent(cfg, log, false)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if !*noLKG {
		err := a.LoadLastKnownGood(ctx)
		if err == nil {
			return nil
		}
		if !errors.Is(err, state.ErrNotFound) {
			log.Error("last-known-good unusable; applying baseline", events.Attr(events.LKGUnusable), "err", err)
		}
	}
	if err := a.ApplyBaseline(ctx); err != nil {
		return err
	}
	log.Info("baseline applied (drop all inbound except the safe list)", events.Attr(events.BaselineApplied))
	return nil
}

// cmdSeedState fills state_dir with the verified current manifest and lists
// without touching nftables or the proxy, for baking last-known-good into a
// machine image (issue #1).
func cmdSeedState(args []string) error {
	fs := flag.NewFlagSet("seed-state", flag.ExitOnError)
	cfgPath, get := agentFlags(fs)
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath, get())
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	a, _, err := buildAgent(cfg, log, true)
	if err != nil {
		return err
	}
	v, err := a.SeedState(context.Background())
	if err != nil {
		return err
	}
	log.Info("last-known-good seeded; the kernel was not changed", events.Attr(events.StateSeeded), "version", v, "state_dir", cfg.StateDir)
	return nil
}

// startDropLog binds the NFLOG group of log.drops and logs dropped packets
// as drop events until ctx is done. A failure to bind is logged and shown in
// /status; enforcement does not depend on it.
func startDropLog(ctx context.Context, cfg *config.AgentConfig, log *slog.Logger, rep *report.Reporter) {
	group := *cfg.Log.Drops.NFLOGGroup
	st := &report.DropLogStatus{NFLOGGroup: group}
	l, err := droplog.Listen(droplog.Options{Group: uint16(group), Marker: render.DropLogPrefix, CopySize: render.DropLogSnaplen})
	if err != nil {
		st.Error = err.Error()
		rep.Update(func(s *report.Status) { s.DropLogging = st })
		log.Error("drop logging unavailable", events.Attr(events.Capabilities), "err", err)
		return
	}
	st.Listening = true
	rep.Update(func(s *report.Status) { s.DropLogging = st })
	em := &droplog.Emitter{Log: log, MaxPerSecond: *cfg.Log.Drops.MaxEventsPerSecond, Counter: rep}
	go em.FlushEvery(ctx, 5*time.Second)
	go func() {
		err := l.Run(ctx, em.Handle, func(error) { rep.ObserveDropsLost() })
		if err != nil {
			log.Error("drop logging stopped", events.Attr(events.Capabilities), "err", err)
			rep.Update(func(s *report.Status) {
				s.DropLogging = &report.DropLogStatus{NFLOGGroup: group, Error: err.Error()}
			})
		}
	}()
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath, get := agentFlags(fs)
	once := fs.Bool("once", false, "reconcile once and exit")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath, get())
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	log.Info("starting", events.Attr(events.Start), "version", version, "environment", cfg.Environment,
		"mode", cfg.Mode, "trigger", cfg.Trigger.Type, "once", *once, "drop_logging", cfg.Log.Drops.Enabled)
	// The rollback self-check (spec 9) includes our own /healthz, except
	// with --once where nothing serves it.
	// Revocation (spec 8): probe the kill layers once at startup.
	rev := revoke.New(revoke.Options{Settings: cfg.Revocation, Log: log})
	rev.Probe()
	// Proxy mode (spec 14, D18): the handoff to nfsync proxy is written by
	// run only; apply-baseline leaves it alone.
	proxy, err := newProxyApplier(cfg, log)
	if err != nil {
		return err
	}
	var mainSource source.Source
	a, rep, err := buildAgent(cfg, log, true, func(d *reconcile.Deps) {
		if !*once {
			d.HealthCheck = rollbackHealthCheck(cfg.Listen)
		}
		d.Revoker = rev
		if proxy != nil {
			d.Proxy = proxy
		}
		mainSource = d.Source
	})
	if err != nil {
		return err
	}
	rep.Update(func(s *report.Status) { st := rev.Status(); s.Revocation = &st })
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Startup (spec section 7): baseline first, then last-known-good, then fetch.
	if err := a.LoadLastKnownGood(ctx); err != nil {
		kept := false
		if !errors.Is(err, state.ErrNotFound) {
			log.Error("last-known-good unusable", events.Attr(events.LKGUnusable), "err", err)
			// A restart must not replace enforced rules with the baseline
			// (issue #1); at boot the table is empty and this keeps nothing.
			var kerr error
			if kept, kerr = a.KeepKernelRuleset(ctx, err); kerr != nil {
				log.Error("cannot read the kernel ruleset; applying baseline", "err", kerr)
			} else if kept {
				log.Warn("keeping the ruleset already in the kernel until a valid manifest arrives", events.Attr(events.KernelKept))
			}
		}
		if !kept {
			if err := a.ApplyBaseline(ctx); err != nil {
				return err
			}
			log.Info("baseline applied (drop all inbound except the safe list)", events.Attr(events.BaselineApplied))
		}
	}
	if *once {
		return a.Reconcile(ctx)
	}
	if cfg.Log.Drops.Enabled {
		startDropLog(ctx, cfg, log, rep)
	}

	srv := newStatusServer(cfg.Listen, rep.Handler())
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	if !isLoopbackListen(cfg.Listen) {
		log.Warn("status endpoint listens beyond loopback; /status and /metrics are unauthenticated, restrict access with the safe list or a firewall",
			"listen", cfg.Listen)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("status server", "err", err)
		}
	}()
	defer srv.Close()

	drift := config.DefaultDriftCheckInterval
	if cfg.DriftCheckInterval != nil && cfg.DriftCheckInterval.Duration > 0 {
		drift = cfg.DriftCheckInterval.Duration
	}
	go func() {
		t := time.NewTicker(drift)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := a.CheckDrift(ctx); err != nil {
					log.Error("drift check", "err", err)
				}
			}
		}
	}()

	pass := func(ctx context.Context) { _ = a.Reconcile(ctx) }
	switch cfg.Trigger.Type {
	case config.TriggerStatic:
		trigger.Static(ctx, pass)
		<-ctx.Done() // keep serving status and drift checks
	case "", config.TriggerPull:
		interval := config.DefaultPullInterval
		if cfg.Trigger.Interval != nil && cfg.Trigger.Interval.Duration > 0 {
			interval = cfg.Trigger.Interval.Duration
		}
		jitter := config.DefaultJitterPercent
		if cfg.Trigger.JitterPercent != nil {
			jitter = *cfg.Trigger.JitterPercent
		}
		trigger.Pull(ctx, interval, jitter, pass)
	case config.TriggerWatch:
		w, ok := mainSource.(source.Watcher)
		if !ok {
			return fmt.Errorf("trigger %q: source type %q does not support blocking queries; use \"pull\"", cfg.Trigger.Type, cfg.Source.Type)
		}
		interval := config.DefaultWatchInterval
		if cfg.Trigger.Interval != nil && cfg.Trigger.Interval.Duration > 0 {
			interval = cfg.Trigger.Interval.Duration
		}
		log.Info("watching the source for changes", "manifest", cfg.Source.Manifest, "max_interval", interval)
		trigger.Watch(ctx, w, cfg.Source.Manifest, interval, pass,
			trigger.WithLogger(log), trigger.OnContact(func(idx string) { a.SourceContact(idx) }))
	default:
		return fmt.Errorf("trigger %q: %w", cfg.Trigger.Type, config.ErrNotImplemented)
	}
	log.Info("shutting down; kernel rules stay in place", events.Attr(events.Stop))
	return nil
}

// newStatusServer returns the /healthz, /status, /metrics server with
// limits so slow or idle clients cannot hold connections open (slowloris):
// the endpoints read no request body and write small documents.
func newStatusServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// isLoopbackListen reports whether the listen address binds only loopback
// ("localhost" counts; an empty or unspecified host does not).
func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// localHTTPClient is the client for the agent's own endpoints: no proxy
// from the environment, no keep-alives, and redirects are not followed (the
// agent never redirects; a 3xx means something else answers on the port).
func localHTTPClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// localURL is http://<listen><path>, with an unspecified listen host
// (0.0.0.0, ::, empty) replaced by loopback.
func localURL(listen, path string) string {
	host, port, err := net.SplitHostPort(listen)
	if err == nil {
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
			if ip != nil && ip.To4() == nil {
				host = "::1"
			}
		}
		listen = net.JoinHostPort(host, port)
	}
	return "http://" + listen + path
}

// selfHealthCheckTimeout bounds one self-check when the caller's context
// has no deadline (a variable for tests).
var selfHealthCheckTimeout = 10 * time.Second

// selfHealthCheck returns a check that GETs the agent's own /healthz. An
// unspecified listen host (0.0.0.0, ::) is reached over loopback.
func selfHealthCheck(listen string) func(context.Context) error {
	url := localURL(listen, "/healthz")
	client := localHTTPClient()
	return func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, selfHealthCheckTimeout)
			defer cancel()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusOK {
			return &statusError{url: url, status: resp.Status, proxyOnly: resp.Header.Get(report.ProxyHealthHeader) != ""}
		}
		return nil
	}
}

// statusError is a /healthz answer other than 200. proxyOnly is set when
// the agent reported that only the proxy is not ready
// (report.ProxyHealthHeader).
type statusError struct {
	url, status string
	proxyOnly   bool
}

// rollbackHealthCheck is the /healthz check of the rollback self-check
// (spec 9). A 503 caused only by the proxy (it has not acknowledged the
// config, typically because it is not running) passes: a proxy rejection
// is already handled by the handoff, and a stopped proxy must not turn
// every new manifest into a nftables rollback.
func rollbackHealthCheck(listen string) func(context.Context) error {
	check := selfHealthCheck(listen)
	return func(ctx context.Context) error {
		err := check(ctx)
		var se *statusError
		if errors.As(err, &se) && se.proxyOnly {
			return nil
		}
		return err
	}
}

func (e *statusError) Error() string { return "GET " + e.url + ": " + e.status }

// cmdHealthcheck is for container probes (the image has no curl or shell):
// it exits 0 iff the local agent's /healthz answers 200, i.e. a config
// (fresh or last-known-good) is enforced. With --live any HTTP answer counts
// (the agent is up and serving, even while still in baseline), for a
// liveness probe that must not restart an agent waiting for its source.
func cmdHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	def := config.DefaultListen
	if v := os.Getenv("NFSYNC_LISTEN"); v != "" {
		def = v
	}
	listen := fs.String("listen", def, "agent listen address (default: $NFSYNC_LISTEN, else "+config.DefaultListen+")")
	live := fs.Bool("live", false, "succeed on any HTTP answer, not only 200")
	timeout := fs.Duration("timeout", 3*time.Second, "time limit")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	return healthcheck(ctx, *listen, *live)
}

func healthcheck(ctx context.Context, listen string, live bool) error {
	err := selfHealthCheck(listen)(ctx)
	var se *statusError
	if live && errors.As(err, &se) {
		return nil
	}
	return err
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	def := config.DefaultListen
	if v := os.Getenv("NFSYNC_LISTEN"); v != "" {
		def = v
	}
	listen := fs.String("listen", def, "agent status address (default: $NFSYNC_LISTEN, else "+config.DefaultListen+")")
	fs.Parse(args)
	return fetchStatus(*listen, os.Stdout)
}

// fetchStatus copies the local agent's /status to w (at most 16 MiB).
func fetchStatus(listen string, w io.Writer) error {
	c := localHTTPClient()
	c.Timeout = 5 * time.Second
	url := localURL(listen, "/status")
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &statusError{url: url, status: resp.Status}
	}
	_, err = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
	return err
}

// cmdValidate checks a manifest offline: syntax, schema, semantics, and, if
// the referenced list files exist next to it, their hashes and contents.
func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	strict := fs.Bool("strict", false, "strict list parsing (host bits set is an error)")
	env := fs.String("environment", "", "expected environment")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: nfsync validate [--strict] [--environment E] <config.json>")
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m, err := config.ParseManifestJSONC(data)
	if err != nil {
		return err
	}
	warnings, err := config.ValidateManifest(m, config.ValidateOptions{Environment: *env, Now: time.Now(), AllowFailOpen: true})
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	if err != nil {
		return err
	}
	if m.Filter != nil {
		dir := filepath.Dir(path)
		sizes := map[string]int{}
		for name, ref := range m.Filter.Lists {
			raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ref.Ref)))
			if errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "note: list %q not found locally (%s); hash not checked\n", name, ref.Ref)
				continue
			}
			if err != nil {
				return err
			}
			if got := lists.SHA256Hex(raw); got != ref.SHA256 {
				return fmt.Errorf("list %q: sha256 %s does not match manifest %s", name, got, ref.SHA256)
			}
			l, warns, err := lists.ParseWithOptions(ref.Ref, strings.NewReader(string(raw)), lists.ParseOptions{Strict: *strict})
			for _, w := range warns {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
			if err != nil {
				return err
			}
			if sum := lists.ExpiredSummary(l, time.Now(), 10); sum != "" {
				fmt.Fprintf(os.Stderr, "warning: list %q (%s): %s; agents ignore them\n", name, ref.Ref, sum)
			}
			sizes[name] = l.Len()
			for _, w := range config.WarnDenyAll(m, name, lists.ContainsDefaultRoute(l)) {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
		}
		if len(sizes) == len(m.Filter.Lists) {
			if err := config.ValidateListSizes(m, sizes, nil, 0); err != nil {
				return err
			}
		}
	}
	fmt.Printf("%s: OK (version %d, environment %s)\n", path, m.Version, m.Environment)
	return nil
}

// cmdRender prints the nft ruleset the agent would apply for a manifest and
// its local list files, without touching the kernel.
func cmdRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	cfgPath, get := agentFlags(fs)
	baseline := fs.Bool("baseline", false, "render the baseline instead of a manifest")
	proxy := fs.Bool("proxy", false, "print the config.json the agent would hand over to nfsync proxy for the manifest's proxy stanza instead")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath, get())
	if err != nil {
		return err
	}
	if *baseline {
		rs, err := render.Baseline(cfg.TableName, cfg.SafeList)
		if err != nil {
			return err
		}
		fmt.Print(render.Text(rs))
		return nil
	}
	if fs.NArg() != 1 {
		return errors.New("usage: nfsync render [--config ...] [--proxy] <config.json> | --baseline")
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m, err := config.ParseManifestJSONC(data)
	if err != nil {
		return err
	}
	if _, err := config.ValidateManifest(m, config.ValidateOptions{AllowFailOpen: true}); err != nil {
		return err
	}
	in := render.Input{Table: cfg.TableName, DefaultInbound: cfg.DefaultInbound, SafeList: cfg.SafeList,
		Lists: map[string]lists.List{}}
	if m.Filter != nil {
		for name, ref := range m.Filter.Lists {
			raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), filepath.FromSlash(ref.Ref)))
			if err != nil {
				return fmt.Errorf("list %q: %w", name, err)
			}
			l, _, err := lists.Parse(ref.Ref, strings.NewReader(string(raw)))
			if err != nil {
				return err
			}
			in.Lists[name] = l
		}
		for _, p := range m.Filter.Policies {
			in.Policies = append(in.Policies, render.PolicyInput{Policy: p, State: render.Enforcing})
		}
	}
	if *proxy {
		if m.Proxy == nil {
			return errors.New("the manifest has no proxy stanza")
		}
		// Lists keep their expiry: the proxy enforces it itself. The
		// manifest hash is that of the file as given (the agent hashes the
		// signed bytes it fetched).
		c, err := proxyhandoff.Compile(proxyhandoff.Input{Manifest: m, ManifestSHA256: lists.SHA256Hex(data),
			Lists: in.Lists, Local: proxyhandoff.LocalFrom(cfg)})
		if err != nil {
			return err
		}
		b, err := handoff.Encode(c)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	rs, err := render.Render(in)
	if err != nil {
		return err
	}
	fmt.Print(render.Text(rs))
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyID := fs.String("key-id", "", "key id (e.g. prod-2026)")
	out := fs.String("out", "", "private key file to create (mode 0600)")
	fs.Parse(args)
	if *keyID == "" || *out == "" {
		return errors.New("usage: nfsync keygen --key-id ID --out FILE")
	}
	pub, priv, err := sign.GenerateKey()
	if err != nil {
		return err
	}
	if err := sign.WritePrivateKeyFile(*out, priv, *keyID); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(config.PublicKey{KeyID: *keyID, PublicKey: sign.EncodePublicKey(pub)}, "", "  ")
	fmt.Printf("private key written to %s\nadd this to signing.public_keys in agent.json:\n%s\n", *out, b)
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	fs.Parse(args)
	if *keyPath == "" || fs.NArg() != 1 {
		return errors.New("usage: nfsync sign --key FILE <config.json>")
	}
	priv, keyID, err := sign.LoadPrivateKeyFile(*keyPath)
	if err != nil {
		return err
	}
	if keyID == "" {
		return errors.New("key file has no Key-Id header")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	// Refuse to sign something the agent would reject.
	if _, err := config.ParseManifest(data); err != nil {
		return fmt.Errorf("not signing an invalid manifest: %w", err)
	}
	sig, err := sign.Sign(data, keyID, priv)
	if err != nil {
		return err
	}
	out := fs.Arg(0) + reconcile.SignatureSuffix
	if err := os.WriteFile(out, sig, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (key %s)\n", out, keyID)
	return nil
}

func cmdHash(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: nfsync hash <list-file>...")
	}
	for _, p := range args {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", lists.SHA256Hex(b), p)
	}
	return nil
}

func cmdSchema(args []string) error {
	fs := flag.NewFlagSet("schema", flag.ExitOnError)
	agent := fs.Bool("agent", false, "print the agent config schema instead of the manifest schema")
	fs.Parse(args)
	gen := config.ManifestSchema
	if *agent {
		gen = config.AgentConfigSchema
	}
	b, err := gen()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
