package main

// `nfsync proxy` and `nfsync proxy reload`: the built-in TCP proxy
// (docs/design/builtin-proxy.md). It runs as its own unprivileged service
// and serves the config the agent hands over in /run/nfsync/proxy.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/daemon"
	"github.com/shadowdao/nfsync/internal/proxy/endpoint"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

const proxyUsage = `usage:
  nfsync proxy [flags]                       run the built-in proxy
  nfsync proxy reload --pid PID [--timeout D] upgrade the running proxy to the binary on disk
                                             without closing its ports (systemctl reload)
  nfsync proxy server drain BACKEND SERVER   send the server no new connections (existing ones
                                             continue); kept across reloads, not restarts
  nfsync proxy server ready BACKEND SERVER   end a drain
    [--status-dir DIR]                       the running proxy's status directory
`

// proxyFlags are the process-level settings of `nfsync proxy` (design note
// section 3.6). Flags override NFSYNC_PROXY_* environment variables.
type proxyFlags struct {
	listen              string
	handoffDir          string
	statusDir           string
	drainTimeout        time.Duration
	stopGrace           time.Duration
	upgradeDrainTimeout time.Duration
	logFormat           string
}

func envString(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(name)
	if !ok || v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%s: invalid duration %q", name, v)
	}
	return d, nil
}

func parseProxyFlags(args []string) (*proxyFlags, error) {
	f := &proxyFlags{}
	var err error
	durs := []struct {
		dst  *time.Duration
		env  string
		def  time.Duration
		flag string
		help string
	}{
		{&f.drainTimeout, "NFSYNC_PROXY_DRAIN_TIMEOUT", 120 * time.Second, "drain-timeout", "how long connections may continue on stop"},
		{&f.stopGrace, "NFSYNC_PROXY_STOP_GRACE", 0, "stop-grace", "keep accepting this long after /healthz turns 503 on stop"},
		{&f.upgradeDrainTimeout, "NFSYNC_PROXY_UPGRADE_DRAIN_TIMEOUT", time.Hour, "upgrade-drain-timeout", "how long the old process keeps its connections after an upgrade"},
	}
	for _, d := range durs {
		if *d.dst, err = envDuration(d.env, d.def); err != nil {
			return nil, err
		}
	}
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.StringVar(&f.listen, "listen", envString("NFSYNC_PROXY_LISTEN", "127.0.0.1:9181"), "address of /healthz, /status and /metrics")
	fs.StringVar(&f.handoffDir, "handoff-dir", envString("NFSYNC_PROXY_HANDOFF_DIR", "/run/nfsync/proxy"), "directory the agent writes config.json to")
	fs.StringVar(&f.statusDir, "status-dir", envString("NFSYNC_PROXY_STATUS_DIR", "/run/nfsync-proxy"), "directory for status.json")
	fs.StringVar(&f.logFormat, "log-format", envString("NFSYNC_LOG_FORMAT", "json"), "log format: json or text")
	for _, d := range durs {
		fs.DurationVar(d.dst, d.flag, *d.dst, d.help)
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if f.logFormat != "json" && f.logFormat != "text" {
		return nil, fmt.Errorf("--log-format: %q is not json or text", f.logFormat)
	}
	if _, _, err := net.SplitHostPort(f.listen); err != nil {
		return nil, fmt.Errorf("--listen: %v", err)
	}
	return f, nil
}

func cmdProxy(args []string) error {
	if len(args) > 0 && args[0] == "reload" {
		return cmdProxyReload(args[1:])
	}
	if len(args) > 0 && args[0] == "server" {
		return cmdProxyServer(args[1:])
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Print(proxyUsage)
		return nil
	}
	f, err := parseProxyFlags(args)
	if err != nil {
		return err
	}
	o := &slog.HandlerOptions{Level: slog.LevelInfo}
	log := slog.New(slog.NewJSONHandler(os.Stderr, o))
	if f.logFormat == "text" {
		log = slog.New(slog.NewTextHandler(os.Stderr, o))
	}

	inh, err := daemon.TakeInherited()
	if err != nil {
		return err
	}
	upgraded := inh != nil
	metrics := endpoint.NewMetrics()
	m := backend.NewManager(backend.Options{Log: log, Metrics: metrics})
	if upgraded && len(inh.State) > 0 {
		if err := m.Restore(inh.State); err != nil {
			log.Warn("proxy: backend state from the previous process unusable; starting fresh", "err", err)
		}
	}
	// KeepAlive -1: the proxy sets its own keepalive on each connection.
	lc := net.ListenConfig{KeepAlive: -1}
	p := proxy.New(proxy.Options{
		Log: log, Connector: proxy.NewConnector(m), DrainTimeout: f.drainTimeout,
		Listen: func(ctx context.Context, network, addr string) (net.Listener, error) {
			if ln, ok := inh.Take(addr); ok {
				return ln, nil
			}
			return lc.Listen(ctx, network, addr)
		},
		ListenPacket: func(ctx context.Context, network, addr string) (net.PacketConn, error) {
			if pc, ok := inh.TakePacket("udp/" + addr); ok {
				return pc, nil
			}
			return lc.ListenPacket(ctx, network, addr)
		},
		Metrics: metrics,
	})
	d := daemon.New(daemon.Options{HandoffDir: f.handoffDir, StatusDir: f.statusDir, DrainTimeout: f.drainTimeout,
		StopGrace: f.stopGrace, Version: version, Log: log, Proxy: p, Backends: m})
	// Operator commands (nfsync proxy server drain|ready). An upgrade's new
	// process takes the socket path over.
	ctlLn, err := daemon.ListenControl(f.statusDir)
	if err != nil {
		log.Warn("proxy control socket unavailable; nfsync proxy server will not work", "err", err)
	}

	httpLn, ok := inh.Take(daemon.HTTPKey)
	if !ok {
		if httpLn, err = net.Listen("tcp", f.listen); err != nil {
			inh.Ready(err)
			return fmt.Errorf("--listen %s: %w", f.listen, err)
		}
	}
	httpFile, err := httpLn.(*net.TCPListener).File() // kept for upgrades
	if err != nil {
		return err
	}
	defer httpFile.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctlCtx, stopCtl := context.WithCancel(ctx)
	defer stopCtl()
	if ctlLn != nil {
		go daemon.ServeControl(ctlCtx, ctlLn, m, log)
	}
	src := &proxySource{d: d, p: p, m: m, started: time.Now()}
	handler := metrics.Handler(src)
	srvCtx, stopHTTP := context.WithCancel(ctx)
	defer stopHTTP()
	httpDone := make(chan error, 1)
	go func() {
		httpDone <- endpoint.Serve(srvCtx, endpoint.WrapOptionalProxy(httpLn, 3*time.Second), handler)
	}()

	loadErr := d.Load(ctx)
	if upgraded {
		inh.CloseUnused()
		inh.Ready(loadErr)
		if loadErr != nil {
			return loadErr
		}
		log.Info("proxy upgraded; this process now serves", events.Attr(events.ProxyUpgrade), "pid", os.Getpid(), "version", version)
	} else {
		daemon.Ready()
		log.Info("proxy started", "version", version, "listen", f.listen, "handoff_dir", f.handoffDir)
	}

	runCtx, stopRun := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() { d.Run(runCtx); close(runDone) }()

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGTERM, os.Interrupt, syscall.SIGUSR2)
	defer signal.Stop(sigs)
	for sig := range sigs {
		if sig == syscall.SIGUSR2 {
			child, err := upgrade(ctx, p, m, httpFile)
			if err != nil {
				log.Error("proxy upgrade failed; this process keeps serving", events.Attr(events.ProxyUpgrade),
					"result", "failed", "err", err)
				continue
			}
			// The new process serves the same sockets. Stop writing
			// status, close our copies and drain.
			log.Info("proxy upgrade done; draining this process", events.Attr(events.ProxyUpgrade),
				"result", "handed_over", "new_pid", child.PID, "drain_timeout", f.upgradeDrainTimeout.String())
			stopRun()
			<-runDone
			stopHTTP()
			<-httpDone
			stopCtl() // the new process serves drain and ready now
			drainCtx, cancelDrain := context.WithTimeout(ctx, f.upgradeDrainTimeout)
			go func() { <-sigs; cancelDrain() }() // a stop during the drain ends it
			p.Shutdown(drainCtx)
			cancelDrain()
			m.Close()
			return nil
		}
		break
	}
	log.Info("proxy stopping", "signal", "term")
	stopRun()
	<-runDone
	shutCtx, cancelShut := context.WithCancel(ctx)
	go func() { <-sigs; cancelShut() }() // a second signal skips the drain
	d.Shutdown(shutCtx)
	cancelShut()
	stopHTTP()
	<-httpDone
	m.Close()
	return nil
}

// upgrade starts the binary on disk with this process's sockets.
func upgrade(ctx context.Context, p *proxy.Proxy, m *backend.Manager, httpFile *os.File) (*daemon.Child, error) {
	files, err := p.ListenerFiles()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	files[daemon.HTTPKey] = httpFile
	state, err := m.State()
	if err != nil {
		return nil, err
	}
	exe, err := executablePath()
	if err != nil {
		return nil, err
	}
	child, err := daemon.StartUpgrade(ctx, exe, os.Args[1:], files, state)
	delete(files, daemon.HTTPKey) // still ours, closed by the caller
	return child, err
}

// executablePath is the binary on disk (argv[0] resolved), which after a
// package upgrade is the new version; /proc/self/exe would be the old one.
func executablePath() (string, error) {
	if filepath.IsAbs(os.Args[0]) {
		return os.Args[0], nil
	}
	return exec.LookPath(os.Args[0])
}

// cmdProxyReload signals the running proxy to upgrade and waits until a
// new process reports in status.json.
func cmdProxyReload(args []string) error {
	fs := flag.NewFlagSet("proxy reload", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "PID of the running proxy ($MAINPID)")
	timeout := fs.Duration("timeout", 60*time.Second, "how long to wait for the new process")
	statusDir := fs.String("status-dir", envString("NFSYNC_PROXY_STATUS_DIR", "/run/nfsync-proxy"), "directory of status.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pid <= 1 {
		return errors.New("--pid is required")
	}
	start := time.Now()
	if err := syscall.Kill(*pid, syscall.SIGUSR2); err != nil {
		return fmt.Errorf("signal %d: %w", *pid, err)
	}
	deadline := start.Add(*timeout)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		s, err := handoff.ReadStatus(*statusDir)
		if err != nil || s.PID == *pid || s.PID == 0 || s.StartedAt.Before(start.Add(-time.Second)) {
			continue
		}
		if s.Result == handoff.ResultRejected {
			continue // the new process never reports rejected and stays; keep waiting for the old one's verdict
		}
		fmt.Printf("proxy upgraded: pid %d -> %d (version %s)\n", *pid, s.PID, s.Version)
		return nil
	}
	if err := syscall.Kill(*pid, 0); err == nil {
		return fmt.Errorf("no new proxy process within %s; pid %d keeps serving (see its log)", *timeout, *pid)
	}
	return fmt.Errorf("no new proxy process within %s", *timeout)
}

// proxySource feeds the HTTP endpoint.
type proxySource struct {
	d       *daemon.Daemon
	p       *proxy.Proxy
	m       *backend.Manager
	started time.Time
}

func (s *proxySource) Healthy() (bool, string) { return s.d.Healthy() }
func (s *proxySource) Status() any             { return s.d.Status() }

func (s *proxySource) Gauges() endpoint.Gauges {
	g := endpoint.Gauges{Active: s.p.ActiveByListener(), ListenerStates: s.p.States(), Backends: s.m.Status(),
		EventsSuppressed: s.p.EventsSuppressed(), StartTime: s.started, Version: version}
	if h := s.p.Hash(); h != "" {
		at, v := s.d.AppliedAt()
		g.Config = &endpoint.ConfigInfo{ManifestVersion: v, Hash: h, AppliedAt: at}
	}
	return g
}

// cmdProxyServer is `nfsync proxy server drain|ready BACKEND SERVER`.
func cmdProxyServer(args []string) error {
	fs := flag.NewFlagSet("proxy server", flag.ContinueOnError)
	dir := fs.String("status-dir", envString("NFSYNC_PROXY_STATUS_DIR", "/run/nfsync-proxy"), "the running proxy's status directory")
	if len(args) == 0 || (args[0] != "drain" && args[0] != "ready") {
		return fmt.Errorf("usage: nfsync proxy server drain|ready BACKEND SERVER [--status-dir DIR]")
	}
	op := args[0]
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	// Flags may also follow the names.
	pos := fs.Args()
	if len(pos) > 2 {
		if err := fs.Parse(pos[2:]); err != nil {
			return err
		}
		pos = pos[:2]
	}
	if len(pos) != 2 {
		return fmt.Errorf("usage: nfsync proxy server %s BACKEND SERVER [--status-dir DIR]", op)
	}
	if err := daemon.Control(*dir, daemon.ControlRequest{Op: op, Backend: pos[0], Server: pos[1]}); err != nil {
		return err
	}
	fmt.Printf("%s/%s: %s\n", pos[0], pos[1], map[string]string{"drain": "draining", "ready": "ready"}[op])
	return nil
}
