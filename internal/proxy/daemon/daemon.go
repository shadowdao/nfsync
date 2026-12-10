// Package daemon runs `nfsync proxy`: it watches the handoff directory the
// agent writes, applies each new config to the proxy runtime, reports the
// result and a heartbeat in status.json, keeps listener staleness states
// current, and drains on stop. See docs/design/builtin-proxy.md section 5.
package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// Options configure a Daemon.
type Options struct {
	HandoffDir string
	StatusDir  string
	// DrainTimeout bounds the drain on stop.
	DrainTimeout time.Duration
	// StopGrace keeps accepting while /healthz reports 503 on stop.
	StopGrace time.Duration
	Version   string
	Log       *slog.Logger
	Proxy     *proxy.Proxy
	Backends  *backend.Manager
	// PollInterval is the fallback poll of the handoff directory (5s).
	PollInterval time.Duration
	// HeartbeatInterval is how often status.json is rewritten (2s).
	HeartbeatInterval time.Duration
	Now               func() time.Time
}

// Daemon is a running `nfsync proxy`.
type Daemon struct {
	o         Options
	startedAt time.Time

	mu        sync.Mutex
	cfgInfo   handoff.FileInfo
	freshInfo handoff.FileInfo
	hash      string // hash of the config.json last processed
	result    string
	errText   string
	listeners []handoff.ListenerStatus
	appliedAt time.Time
	version   int64

	stopping atomic.Bool
}

// New returns a Daemon.
func New(o Options) *Daemon {
	if o.PollInterval <= 0 {
		o.PollInterval = 5 * time.Second
	}
	if o.HeartbeatInterval <= 0 {
		o.HeartbeatInterval = 2 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	return &Daemon{o: o, startedAt: o.Now()}
}

// Run watches the handoff directory and keeps status.json current until
// ctx is done. It does not stop the proxy: call Shutdown afterwards.
func (d *Daemon) Run(ctx context.Context) {
	w := newWatcher(d.o.HandoffDir, d.o.PollInterval)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); w.run(ctx) }()
	defer wg.Wait()
	hb := time.NewTicker(d.o.HeartbeatInterval)
	defer hb.Stop()
	st := time.NewTicker(time.Second)
	defer st.Stop()
	d.writeStatus()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.C:
			if d.check(ctx) {
				d.writeStatus()
			}
		case <-hb.C:
			d.writeStatus()
		case <-st.C:
			d.o.Proxy.CheckStates()
		}
	}
}

// Load reads the handoff files once, applies a config if there is one,
// and writes status.json. It returns an error if config.json exists but
// was not applied (a new process after an upgrade reports this to the old
// one, which keeps serving).
func (d *Daemon) Load(ctx context.Context) error {
	d.check(ctx)
	d.writeStatus()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.result == handoff.ResultRejected {
		return errors.New("config rejected: " + d.errText)
	}
	return nil
}

// check reads the handoff files if they changed. It reports whether
// status.json should be rewritten at once.
func (d *Daemon) check(ctx context.Context) bool {
	changed := false
	if fi, err := handoff.Stat(d.o.HandoffDir, handoff.FreshnessFile); err == nil && fi != d.freshInfo {
		f, err := handoff.ReadFreshness(d.o.HandoffDir)
		if err != nil {
			d.o.Log.Warn("proxy: freshness.json unusable", "err", err)
		} else {
			d.freshInfo = fi
			d.o.Proxy.SetFreshness(f)
		}
	}
	fi, err := handoff.Stat(d.o.HandoffDir, handoff.ConfigFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.o.Log.Warn("proxy: cannot stat config.json", "err", err)
		}
		return false
	}
	d.mu.Lock()
	same := fi == d.cfgInfo
	d.mu.Unlock()
	if same {
		return false
	}
	raw, cfg, rfi, err := handoff.ReadConfig(d.o.HandoffDir)
	hash := ""
	if raw != nil {
		hash = handoff.Hash(raw)
	}
	d.mu.Lock()
	d.cfgInfo = rfi
	if err == nil && hash == d.hash && d.result == handoff.ResultApplied {
		d.mu.Unlock()
		return false // rewritten with the same bytes
	}
	d.mu.Unlock()
	if err != nil {
		d.reject(hash, err, nil)
		return true
	}
	results, err := d.o.Proxy.Apply(ctx, raw, cfg, proxy.ApplyOptions{NoRevoke: cfg.NoRevoke})
	var ls []handoff.ListenerStatus
	for _, r := range results {
		s := handoff.ListenerStatus{Name: r.Name, Bound: r.Bound}
		if r.Err != nil {
			s.Error = r.Err.Error()
		}
		ls = append(ls, s)
	}
	if err != nil {
		d.reject(hash, err, ls)
		return true
	}
	d.mu.Lock()
	d.hash, d.result, d.errText, d.listeners = hash, handoff.ResultApplied, "", ls
	d.appliedAt, d.version = d.o.Now(), cfg.ManifestVersion
	d.mu.Unlock()
	changed = true
	return changed
}

func (d *Daemon) reject(hash string, err error, ls []handoff.ListenerStatus) {
	d.o.Log.Error("proxy config rejected; previous config stays in service", events.Attr(events.ProxyConfig),
		"result", handoff.ResultRejected, "err", err)
	d.mu.Lock()
	d.hash, d.result, d.errText, d.listeners = hash, handoff.ResultRejected, err.Error(), ls
	d.mu.Unlock()
}

// writeStatus writes status.json.
func (d *Daemon) writeStatus() {
	d.mu.Lock()
	s := handoff.Status{PID: os.Getpid(), Version: d.o.Version, StartedAt: d.startedAt.UTC(),
		HeartbeatAt: d.o.Now().UTC(), ConfigHash: d.hash, Result: d.result, Error: d.errText, Listeners: d.listeners}
	d.mu.Unlock()
	b, err := handoff.EncodeStatus(s)
	if err == nil {
		err = handoff.WriteFile(d.o.StatusDir, handoff.StatusFile, b, 0o644)
	}
	if err != nil {
		d.o.Log.Warn("proxy: cannot write status.json", "err", err)
	}
}

// Healthy is /healthz: a config from the agent is served, every listener
// of it is bound, and the proxy is not stopping.
func (d *Daemon) Healthy() (bool, string) {
	if d.stopping.Load() {
		return false, "stopping"
	}
	if d.o.Proxy.Hash() == "" {
		return false, "no config from the agent yet"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, l := range d.listeners {
		if !l.Bound && d.hash == d.o.Proxy.Hash() {
			return false, "listener " + l.Name + " not bound"
		}
	}
	return true, ""
}

// StatusDoc is the proxy's /status document.
type StatusDoc struct {
	Version     string                  `json:"version"`
	PID         int                     `json:"pid"`
	StartedAt   time.Time               `json:"started_at"`
	Healthy     bool                    `json:"healthy"`
	Reason      string                  `json:"reason,omitempty"`
	Config      *ConfigStatus           `json:"config,omitempty"`
	LastHandoff *HandoffStatus          `json:"last_handoff,omitempty"`
	Listeners   []ListenerDoc           `json:"listeners,omitempty"`
	Backends    []backend.BackendStatus `json:"backends,omitempty"`
	Active      int                     `json:"active_connections"`
}

// ConfigStatus describes the config in service.
type ConfigStatus struct {
	Hash            string    `json:"hash"`
	ManifestVersion int64     `json:"manifest_version"`
	AppliedAt       time.Time `json:"applied_at"`
}

// HandoffStatus is the result of the last config.json processed.
type HandoffStatus struct {
	Hash   string `json:"hash"`
	Result string `json:"result"`
	Error  string `json:"error,omitempty"`
}

// ListenerDoc is one listener in /status.
type ListenerDoc struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Backend     string `json:"backend"`
	AcceptProxy bool   `json:"accept_proxy"`
	Filtered    bool   `json:"proxy_filtering"`
	State       string `json:"state"`
	Active      int    `json:"active_connections"`
}

// Status returns the /status document.
func (d *Daemon) Status() any {
	ok, reason := d.Healthy()
	doc := StatusDoc{Version: d.o.Version, PID: os.Getpid(), StartedAt: d.startedAt.UTC(), Healthy: ok, Reason: reason,
		Active: d.o.Proxy.Active()}
	d.mu.Lock()
	if d.hash != "" {
		doc.LastHandoff = &HandoffStatus{Hash: d.hash, Result: d.result, Error: d.errText}
	}
	appliedAt, version := d.appliedAt, d.version
	d.mu.Unlock()
	if cfg := d.o.Proxy.Config(); cfg != nil {
		doc.Config = &ConfigStatus{Hash: d.o.Proxy.Hash(), ManifestVersion: version, AppliedAt: appliedAt.UTC()}
		states := d.o.Proxy.States()
		active := d.o.Proxy.ActiveByListener()
		for _, l := range cfg.Proxy.Listeners {
			doc.Listeners = append(doc.Listeners, ListenerDoc{Name: l.Name, Address: l.Address, Port: l.Port,
				Backend: l.Backend, AcceptProxy: l.AcceptProxy, Filtered: l.Filtered(), State: states[l.Name],
				Active: active[l.Name]})
		}
	}
	if d.o.Backends != nil {
		doc.Backends = d.o.Backends.Status()
	}
	return doc
}

// AppliedAt returns when the config in service was applied and its
// manifest version (zero before the first).
func (d *Daemon) AppliedAt() (time.Time, int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.appliedAt, d.version
}

// Shutdown stops the proxy: /healthz turns 503, connections are still
// accepted for StopGrace, then listeners close and connections drain for
// up to DrainTimeout (or until ctx is done).
func (d *Daemon) Shutdown(ctx context.Context) {
	d.stopping.Store(true)
	notify("STOPPING=1")
	if d.o.StopGrace > 0 {
		select {
		case <-time.After(d.o.StopGrace):
		case <-ctx.Done():
		}
	}
	dctx, cancel := context.WithTimeout(ctx, d.o.DrainTimeout)
	defer cancel()
	d.o.Log.Info("proxy stopping; draining connections", events.Attr(events.ProxyDrain),
		"active", d.o.Proxy.Active(), "drain_timeout", d.o.DrainTimeout.String())
	d.o.Proxy.Shutdown(dctx)
	d.writeStatus()
}

// Ready tells systemd the process is running (not necessarily serving:
// a missing config must not fail the unit).
func Ready() { notify("READY=1") }
