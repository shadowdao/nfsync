package proxyhandoff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/securedir"
)

// Defaults.
const (
	// DefaultPollInterval is how often Apply reads status.json while it
	// waits for the acknowledgement.
	DefaultPollInterval = 100 * time.Millisecond
	// HeartbeatMaxAge: a status.json whose heartbeat_at is older than this
	// means the proxy is not running (the proxy writes it every 2s).
	HeartbeatMaxAge = 10 * time.Second
	// FileMode is the mode of the files the agent writes: readable by the
	// proxy's group, which the setgid handoff directory gives them.
	FileMode fs.FileMode = 0o640
)

// Options configures an Applier.
type Options struct {
	// HandoffDir is proxy.handoff_dir. It must exist, be owned by root (or
	// the agent's user) and not be writable by group or others.
	HandoffDir string
	// StatusDir is proxy.status_dir, where the proxy writes status.json.
	StatusDir string
	// CheckTimeout is how long Apply waits for the acknowledgement
	// (proxy.check_timeout). Default 10s.
	CheckTimeout time.Duration
	// PollInterval is how often status.json is read while waiting.
	// Default DefaultPollInterval.
	PollInterval time.Duration
	// Now and Sleep are the clock (tests). Sleep returns ctx's error if ctx
	// ends first. Defaults: time.Now and a timer.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
	Log   *slog.Logger
}

// Applier writes handoff documents and waits for the proxy to acknowledge
// them. Its methods are safe for sequential use by one agent; Process may
// be called concurrently (it only reads status.json).
type Applier struct {
	o Options
}

// New returns an Applier. It does not touch the file system.
func New(o Options) (*Applier, error) {
	for _, d := range []struct{ name, v string }{{"proxy.handoff_dir", o.HandoffDir}, {"proxy.status_dir", o.StatusDir}} {
		if !filepath.IsAbs(d.v) {
			return nil, fmt.Errorf("%s must be an absolute path, got %q", d.name, d.v)
		}
	}
	if o.CheckTimeout <= 0 {
		o.CheckTimeout = 10 * time.Second
	}
	if o.PollInterval <= 0 {
		o.PollInterval = DefaultPollInterval
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Applier{o: o}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// HandoffPath is the path of config.json.
func (a *Applier) HandoffPath() string {
	return filepath.Join(a.o.HandoffDir, handoff.ConfigFile)
}

// checkDir checks that the handoff directory exists and only root (or the
// agent's own user) can change what is in it: the proxy refuses anything
// else, and a writable directory would let others feed it a config.
func (a *Applier) checkDir() error {
	fi, err := os.Stat(a.o.HandoffDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("proxy.handoff_dir %s does not exist (it is created by the nfsync unit's ExecStartPre: "+
				"install -d -m 2750 -o root -g nfsync-proxy %s)", a.o.HandoffDir, a.o.HandoffDir)
		}
		return fmt.Errorf("proxy.handoff_dir: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("proxy.handoff_dir %s is not a directory", a.o.HandoffDir)
	}
	return securedir.Check(a.o.HandoffDir, "proxy.handoff_dir", 0, uint32(os.Geteuid()))
}

// Validate checks c in-process without changing anything: the document
// must encode (handoff validation, the same the proxy runs on load) and
// the handoff directory must be usable.
func (a *Applier) Validate(c *handoff.Config) error {
	if _, err := handoff.Encode(c); err != nil {
		return err
	}
	return a.checkDir()
}

// Result describes one Apply.
type Result struct {
	// Hash is handoff.Hash of the config.json now in place.
	Hash string
	// Written is true when config.json was (re)written.
	Written bool
	// Acknowledged is true when the proxy reported Hash applied with
	// every listener bound.
	Acknowledged bool
	// NotRunning is set (with the reason) when the proxy is not running:
	// no status.json, an unreadable one, or a heartbeat older than
	// HeartbeatMaxAge. That is not an error: the file stays in place for
	// the proxy to pick up when it starts.
	NotRunning string
	// Status is the last status.json read (nil if none could be read).
	Status *handoff.Status
}

// Apply puts c in place and waits for the proxy's acknowledgement:
//
//   - config.json is written (atomic rename) only when its bytes differ
//     from c's. A file that equals c except for no_revoke (a restore
//     written after a rollback) counts as equal, so the next re-enforce of
//     the same config does not rewrite it.
//   - Then status.json is read every PollInterval until it names the hash
//     of config.json: "applied" with every listener of c bound is success;
//     "rejected", or a listener not bound, is an error.
//   - A proxy that is not running is no error (Result.NotRunning).
//   - No acknowledgement within CheckTimeout while the heartbeat is alive
//     is an error.
//
// On error the new config.json stays in place; the caller restores the
// previous one (Apply with NoRevoke set) or removes it (Remove).
func (a *Applier) Apply(ctx context.Context, c *handoff.Config) (Result, error) {
	var res Result
	b, err := handoff.Encode(c)
	if err != nil {
		return res, err
	}
	if err := a.checkDir(); err != nil {
		return res, err
	}
	cur, err := a.readCurrent()
	if err != nil {
		return res, err
	}
	res.Hash = handoff.Hash(b)
	switch {
	case bytes.Equal(cur, b):
	case !c.NoRevoke && cur != nil && bytes.Equal(cur, withNoRevoke(c)):
		res.Hash = handoff.Hash(cur)
	default:
		if err := handoff.WriteFile(a.o.HandoffDir, handoff.ConfigFile, b, FileMode); err != nil {
			return res, fmt.Errorf("write %s: %w", a.HandoffPath(), err)
		}
		res.Written = true
	}
	return res, a.wait(ctx, c, &res)
}

// withNoRevoke returns the encoding of c with NoRevoke set (nil on error).
func withNoRevoke(c *handoff.Config) []byte {
	n := *c
	n.NoRevoke = true
	b, err := handoff.Encode(&n)
	if err != nil {
		return nil
	}
	return b
}

// readCurrent returns the bytes of config.json, or nil when there is none.
func (a *Applier) readCurrent() ([]byte, error) {
	f, err := os.OpenFile(a.HandoffPath(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", a.HandoffPath(), err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, handoff.MaxConfigSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", a.HandoffPath(), err)
	}
	return b, nil
}

// wait polls status.json until the proxy acknowledges res.Hash, rejects
// it, stops running, or CheckTimeout passes.
func (a *Applier) wait(ctx context.Context, c *handoff.Config, res *Result) error {
	deadline := a.o.Now().Add(a.o.CheckTimeout)
	short := res.Hash[:12]
	for {
		st, reason := a.status()
		if reason != "" {
			res.NotRunning, res.Status = reason, nil
			return nil
		}
		res.Status = &st
		if st.ConfigHash == res.Hash {
			switch st.Result {
			case handoff.ResultRejected:
				msg := st.Error
				if msg == "" {
					msg = "no reason given"
				}
				return fmt.Errorf("proxy rejected config %s: %s", short, msg)
			case handoff.ResultApplied:
				if err := checkBound(c, st); err != nil {
					return fmt.Errorf("proxy applied config %s but %w", short, err)
				}
				res.Acknowledged = true
				return nil
			}
		}
		if !a.o.Now().Before(deadline) {
			return fmt.Errorf("proxy did not acknowledge config %s within check_timeout (%s); it reports config %s (%s)",
				short, a.o.CheckTimeout, shortHash(st.ConfigHash), orNone(st.Result))
		}
		if err := a.o.Sleep(ctx, a.o.PollInterval); err != nil {
			return fmt.Errorf("waiting for the proxy to acknowledge config %s: %w", short, err)
		}
	}
}

// checkBound reports the first listener of c that st does not show bound.
func checkBound(c *handoff.Config, st handoff.Status) error {
	bound := make(map[string]handoff.ListenerStatus, len(st.Listeners))
	for _, l := range st.Listeners {
		bound[l.Name] = l
	}
	for _, l := range c.Proxy.Listeners {
		ls, ok := bound[l.Name]
		switch {
		case !ok:
			return fmt.Errorf("listener %q (%s) is not reported bound", l.Name, bindAddr(l))
		case !ls.Bound:
			msg := ls.Error
			if msg == "" {
				msg = "not bound"
			}
			return fmt.Errorf("listener %q (%s) is not bound: %s", l.Name, bindAddr(l), msg)
		}
	}
	return nil
}

func bindAddr(l handoff.Listener) string {
	return fmt.Sprintf("%s port %d", l.Address, l.Port)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return orNone(h)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// status reads status.json. A non-empty reason means the proxy counts as
// not running.
func (a *Applier) status() (handoff.Status, string) {
	st, err := handoff.ReadStatus(a.o.StatusDir)
	if errors.Is(err, fs.ErrNotExist) {
		return st, "proxy not running (no " + filepath.Join(a.o.StatusDir, handoff.StatusFile) + ")"
	}
	if err != nil {
		return st, "proxy not running (status unreadable: " + err.Error() + ")"
	}
	if age := a.o.Now().Sub(st.HeartbeatAt); st.HeartbeatAt.IsZero() || age > HeartbeatMaxAge {
		return st, fmt.Sprintf("proxy not running (last heartbeat %s ago)", age.Round(time.Second))
	}
	return st, ""
}

// Process describes the proxy process as seen in status.json.
type Process struct {
	Running bool
	// Reason says why the proxy counts as not running.
	Reason  string
	PID     int
	Version string
	// HeartbeatAt is the last heartbeat (zero if unknown).
	HeartbeatAt time.Time
	// HeartbeatAge is the heartbeat's age at the time of the call.
	HeartbeatAge time.Duration
	// ConfigHash and Result are the proxy's last processed config.
	ConfigHash string
	Result     string
}

// Process reads status.json and describes the proxy process. It only
// reads, so it may run concurrently with Apply.
func (a *Applier) Process() Process {
	st, reason := a.status()
	p := Process{Running: reason == "", Reason: reason}
	if reason == "" || !st.HeartbeatAt.IsZero() {
		p.PID, p.Version, p.HeartbeatAt = st.PID, st.Version, st.HeartbeatAt
		p.ConfigHash, p.Result = st.ConfigHash, st.Result
		if !st.HeartbeatAt.IsZero() {
			p.HeartbeatAge = a.o.Now().Sub(st.HeartbeatAt)
		}
	}
	return p
}

// Remove deletes config.json (a rollback to the baseline: there is no
// previous config to restore, and a restarted proxy must not load the
// rolled-back one). The proxy keeps serving what it has in memory.
func (a *Applier) Remove() error {
	if err := os.Remove(a.HandoffPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// WriteFreshness writes freshness.json with ref as the staleness reference
// (the time staleness counts from) and the current time as written_at.
func (a *Applier) WriteFreshness(ref time.Time) error {
	if ref.IsZero() {
		return errors.New("freshness: no staleness reference")
	}
	if err := a.checkDir(); err != nil {
		return err
	}
	b, err := handoff.EncodeFreshness(handoff.Freshness{StalenessReference: ref, WrittenAt: a.o.Now()})
	if err != nil {
		return err
	}
	if err := handoff.WriteFile(a.o.HandoffDir, handoff.FreshnessFile, b, FileMode); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Join(a.o.HandoffDir, handoff.FreshnessFile), err)
	}
	return nil
}
