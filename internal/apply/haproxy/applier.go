package haproxy

// On-disk layout under the config directory (proxy.config_dir):
//
//	current -> cfg-<hash>        symlink, swapped atomically (rename(2))
//	cfg-<hash>/haproxy.cfg       one directory per rendered config
//	cfg-<hash>/lists/<name>.acl  ACL pattern files of that config
//	.staging-*                   being written and validated
//
// HAProxy is started with -f <config_dir>/current/haproxy.cfg. The rendered
// config sets "default-path config", so the relative ACL paths resolve
// next to the haproxy.cfg that was loaded: a staged copy validates against
// its own lists, and the live one uses the directory "current" pointed to
// at load time. The previous config directory is kept, so restoring it is
// a symlink swap plus a reload.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/shadowdao/nfsync/internal/securedir"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/apply/cmdenv"
)

// CurrentLink is the name of the symlink to the live config directory.
const CurrentLink = "current"

const genPrefix = "cfg-"

// Options configures an Applier.
type Options struct {
	// Bin is the haproxy executable (default "haproxy").
	Bin string
	// Dir is the config directory nfsync owns (proxy.config_dir).
	Dir string
	// ReloadCommand reloads HAProxy (argv, no shell).
	ReloadCommand []string
	// CheckTimeout bounds `haproxy -c`, each reload command, and the
	// post-reload listener check. Default 10s.
	CheckTimeout time.Duration
	Log          *slog.Logger
	// Dial is used by the listener check (tests). Default net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Result describes one Apply.
type Result struct {
	// Changed is true when a new config was put in place and kept.
	Changed bool
	// Reloads and ReloadErrors count reload command runs and failures,
	// including the reload after a restore.
	Reloads      int
	ReloadErrors int
	// Restored is true when the new config failed after the swap and the
	// previous one was put back.
	Restored bool
}

// Applier renders nothing itself: it puts rendered Configs in place.
type Applier struct {
	o  Options
	mu sync.Mutex
}

// New returns an Applier. It does not touch the file system.
func New(o Options) (*Applier, error) {
	if o.Bin == "" {
		o.Bin = "haproxy"
	}
	if o.Dir == "" || !filepath.IsAbs(o.Dir) {
		return nil, fmt.Errorf("haproxy config dir must be an absolute path, got %q", o.Dir)
	}
	if len(o.ReloadCommand) == 0 {
		return nil, errors.New("haproxy reload command is empty")
	}
	if o.CheckTimeout <= 0 {
		o.CheckTimeout = 10 * time.Second
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Dial == nil {
		var d net.Dialer
		o.Dial = d.DialContext
	}
	return &Applier{o: o}, nil
}

// ConfigPath is the path HAProxy must be started with.
func (a *Applier) ConfigPath() string {
	return filepath.Join(a.o.Dir, CurrentLink, ConfigFile)
}

// CurrentHash returns the hash of the config "current" points to, or ""
// when there is none.
func (a *Applier) CurrentHash() string {
	t, err := os.Readlink(filepath.Join(a.o.Dir, CurrentLink))
	if err != nil {
		return ""
	}
	t = filepath.Base(t)
	if !strings.HasPrefix(t, genPrefix) {
		return ""
	}
	return strings.TrimPrefix(t, genPrefix)
}

// Validate checks c with `haproxy -c` on a staged copy, without changing
// anything. A config identical to the current one is not checked again.
func (a *Applier) Validate(ctx context.Context, c *Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.CurrentHash() == c.Hash {
		return nil
	}
	dir, err := a.stage(c)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	return a.check(ctx, dir)
}

// Apply makes HAProxy serve c: stage and validate it, swap the current
// symlink, run the reload command, and wait until every listener accepts
// TCP connections. It is a no-op when c is byte-identical to the current
// config. A failure before the swap changes nothing; a failure after it
// restores the previous config and reloads again, so on error the previous
// config is in place (or, on a first apply, none).
func (a *Applier) Apply(ctx context.Context, c *Config) (Result, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var res Result
	prev := a.CurrentHash()
	if prev == c.Hash {
		return res, nil
	}
	staged, err := a.stage(c)
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(staged) // no-op after the rename
	if err := a.check(ctx, staged); err != nil {
		return res, err
	}
	gen := filepath.Join(a.o.Dir, genPrefix+c.Hash)
	if err := os.RemoveAll(gen); err != nil {
		return res, err
	}
	if err := os.Rename(staged, gen); err != nil {
		return res, err
	}
	if err := a.swap(c.Hash); err != nil {
		return res, fmt.Errorf("swap config: %w", err)
	}

	cause := a.reload(ctx, &res)
	if cause == nil {
		cause = a.checkListeners(ctx, c.Listeners)
	}
	if cause == nil {
		res.Changed = true
		a.prune(c.Hash, prev)
		return res, nil
	}

	// Put the previous config back. Use a fresh context: a cancelled one
	// (shutdown) must not leave the new, failed config in place.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*a.o.CheckTimeout)
	defer cancel()
	res.Restored = true
	if prev == "" {
		if err := os.Remove(filepath.Join(a.o.Dir, CurrentLink)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return res, fmt.Errorf("%w; removing the failed config also failed: %v", cause, err)
		}
		a.prune("", "")
		return res, fmt.Errorf("%w (no previous config to restore; the failed one was removed)", cause)
	}
	if err := a.swap(prev); err != nil {
		return res, fmt.Errorf("%w; restoring the previous config failed: %v", cause, err)
	}
	if err := a.reload(rctx, &res); err != nil {
		return res, fmt.Errorf("%w; previous config restored but its reload failed: %v", cause, err)
	}
	a.prune(prev, c.Hash)
	return res, fmt.Errorf("%w; previous config restored", cause)
}

// stage writes c into a new staging directory inside the config directory.
// The directory is created if needed and must be writable only by root
// (securedir.Ensure).
func (a *Applier) stage(c *Config) (string, error) {
	if err := securedir.Ensure(a.o.Dir, 0o755, "proxy config dir"); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(a.o.Dir, ".staging-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	for _, p := range c.Paths() {
		if !filepath.IsLocal(filepath.FromSlash(p)) {
			os.RemoveAll(dir)
			return "", fmt.Errorf("config file path %q is not inside the config directory", p)
		}
		dst := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		if err := writeFileSync(dst, c.Files[p]); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// check runs `haproxy -c -f <dir>/haproxy.cfg`.
func (a *Applier) check(ctx context.Context, dir string) error {
	cfg := filepath.Join(dir, ConfigFile)
	out, err := a.run(ctx, []string{a.o.Bin, "-c", "-f", cfg})
	if err != nil {
		return fmt.Errorf("haproxy -c: %w%s", err, detail(out, dir))
	}
	return nil
}

// swap points the current symlink at cfg-<hash> atomically.
func (a *Applier) swap(hash string) error {
	tmp := filepath.Join(a.o.Dir, "."+CurrentLink+".tmp")
	os.Remove(tmp)
	if err := os.Symlink(genPrefix+hash, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(a.o.Dir, CurrentLink)); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(a.o.Dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (a *Applier) reload(ctx context.Context, res *Result) error {
	res.Reloads++
	out, err := a.run(ctx, a.o.ReloadCommand)
	if err != nil {
		res.ReloadErrors++
		return fmt.Errorf("reload command %q: %w%s", a.o.ReloadCommand[0], err, detail(out, ""))
	}
	a.o.Log.Info("haproxy reloaded", "config", a.CurrentHash())
	return nil
}

// run runs argv with the check timeout, returning its combined output.
func (a *Applier) run(ctx context.Context, argv []string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, a.o.CheckTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = cmdenv.Env("NFSYNC_PROXY_CONFIG=" + a.ConfigPath())
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil && cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		err = fmt.Errorf("timed out after %s", a.o.CheckTimeout)
	}
	return out.Bytes(), err
}

// checkListeners waits until every listener accepts a TCP connection, for
// at most the check timeout.
func (a *Applier) checkListeners(ctx context.Context, ls []Listener) error {
	cctx, cancel := context.WithTimeout(ctx, a.o.CheckTimeout)
	defer cancel()
	for _, l := range ls {
		addr := l.CheckAddr()
		var last error
		for {
			dctx, dcancel := context.WithTimeout(cctx, time.Second)
			conn, err := a.o.Dial(dctx, "tcp", addr)
			dcancel()
			if err == nil {
				conn.Close()
				break
			}
			last = err
			t := time.NewTimer(100 * time.Millisecond)
			select {
			case <-cctx.Done():
				t.Stop()
				return fmt.Errorf("listener %q (%s) does not accept connections after reload: %v", l.Name, addr, last)
			case <-t.C:
			}
		}
	}
	return nil
}

// prune removes config directories other than keep... and stale staging
// directories.
func (a *Applier) prune(keep ...string) {
	ents, err := os.ReadDir(a.o.Dir)
	if err != nil {
		return
	}
	k := map[string]bool{}
	for _, h := range keep {
		if h != "" {
			k[genPrefix+h] = true
		}
	}
	for _, e := range ents {
		n := e.Name()
		if (strings.HasPrefix(n, genPrefix) && !k[n]) || strings.HasPrefix(n, ".staging-") {
			if err := os.RemoveAll(filepath.Join(a.o.Dir, n)); err != nil {
				a.o.Log.Warn("prune haproxy config", "dir", n, "err", err)
			}
		}
	}
}

// detail formats command output for an error message: trimmed, staging
// paths shortened, at most 2000 bytes.
func detail(out []byte, dir string) string {
	s := strings.TrimSpace(string(out))
	if dir != "" {
		s = strings.ReplaceAll(s, dir+string(filepath.Separator), "")
	}
	if len(s) > 2000 {
		s = s[:2000] + "..."
	}
	if s == "" {
		return ""
	}
	return ": " + s
}
