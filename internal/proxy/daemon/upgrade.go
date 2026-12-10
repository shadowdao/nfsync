package daemon

// Zero-downtime binary upgrade (design note section 5.3, decision 2).
//
// The running process (P1) starts the binary on disk (P2) with every
// listening socket as an inherited file descriptor, plus two pipes: P1
// writes its backend state to the first, P2 writes "ready" to the second
// once it serves. The sockets stay open throughout, so no connection
// waiting to be accepted is lost and no new one is refused. P1 then stops
// accepting and drains its established connections.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Environment variables passed to P2.
const (
	// EnvInherit maps inherited descriptors to bind keys:
	// "3=127.0.0.1:443,4=[::]:5432,5=http".
	EnvInherit = "NFSYNC_PROXY_INHERIT"
	// EnvUpgrade names the state and ready pipes: "state=6,ready=7".
	EnvUpgrade = "NFSYNC_PROXY_UPGRADE"
	// HTTPKey is the bind key of the HTTP endpoint's socket.
	HTTPKey = "http"
	// ReadyTimeout bounds how long P1 waits for P2.
	ReadyTimeout = 30 * time.Second
	maxState     = 64 << 20
)

// Child is a started P2.
type Child struct {
	Cmd *exec.Cmd
	PID int
}

// StartUpgrade starts P2 = the executable at path (the binary on disk,
// normally the new version) with args, passing sockets (by bind key) and
// state, and waits until P2 reports ready. On any failure P2 is killed
// and P1 continues unchanged.
func StartUpgrade(ctx context.Context, path string, args []string, sockets map[string]*os.File, state []byte) (*Child, error) {
	stateR, stateW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		stateR.Close()
		stateW.Close()
		return nil, err
	}
	defer readyR.Close()
	keys := make([]string, 0, len(sockets))
	for k := range sockets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var files []*os.File
	var inherit []string
	for _, k := range keys {
		inherit = append(inherit, fmt.Sprintf("%d=%s", 3+len(files), k))
		files = append(files, sockets[k])
	}
	stateFD, readyFD := 3+len(files), 4+len(files)
	files = append(files, stateR, readyW)

	cmd := exec.Command(path, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.ExtraFiles = files
	cmd.Env = append(filterEnv(os.Environ()),
		EnvInherit+"="+strings.Join(inherit, ","),
		fmt.Sprintf("%s=state=%d,ready=%d", EnvUpgrade, stateFD, readyFD))
	err = cmd.Start()
	stateR.Close()
	readyW.Close()
	if err != nil {
		stateW.Close()
		return nil, fmt.Errorf("start %s: %w", path, err)
	}
	fail := func(err error) (*Child, error) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	// The state is small; a failed write means P2 is gone.
	go func() {
		_, _ = stateW.Write(state)
		stateW.Close()
	}()
	type line struct {
		s   string
		err error
	}
	ready := make(chan line, 1)
	go func() {
		s, err := bufio.NewReader(io.LimitReader(readyR, 4096)).ReadString('\n')
		ready <- line{s, err}
	}()
	exited := make(chan error, 1)
	go func() { exited <- waitNoReap(cmd) }()
	timer := time.NewTimer(ReadyTimeout)
	defer timer.Stop()
	select {
	case l := <-ready:
		if l.err != nil || strings.TrimSpace(l.s) != "ready" {
			msg := strings.TrimSpace(l.s)
			if msg == "" && l.err != nil {
				msg = "exited before it was ready"
			}
			return fail(errors.New("new process: " + msg))
		}
	case err := <-exited:
		return fail(fmt.Errorf("new process exited: %v", err))
	case <-timer.C:
		return fail(fmt.Errorf("new process not ready within %s", ReadyTimeout))
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	return &Child{Cmd: cmd, PID: cmd.Process.Pid}, nil
}

// waitNoReap waits until the process exits, without reaping it if it is
// still running when it becomes the main process (P1 exits and P2 is
// re-parented). It polls /proc, which is enough for a 30 s window.
func waitNoReap(cmd *exec.Cmd) error {
	for {
		b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "stat"))
		if err != nil {
			return errors.New("gone")
		}
		// Field 3 is the state; Z means exited (zombie).
		if f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:])); len(f) > 0 && f[0] == "Z" {
			return errors.New("exited")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func filterEnv(env []string) []string {
	out := env[:0:0]
	for _, e := range env {
		if strings.HasPrefix(e, EnvInherit+"=") || strings.HasPrefix(e, EnvUpgrade+"=") ||
			strings.HasPrefix(e, "LISTEN_FDS=") || strings.HasPrefix(e, "LISTEN_PID=") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Inherited is what P2 received from P1.
type Inherited struct {
	// Listeners by bind key.
	Listeners map[string]net.Listener
	// Packets are UDP listeners' sockets, by bind key ("udp/addr:port").
	Packets map[string]net.PacketConn
	// State is P1's backend state (nil if none).
	State []byte
	ready *os.File
}

// TakeInherited reads the descriptors and state passed by P1. It returns
// nil when this process was not started by an upgrade.
func TakeInherited() (*Inherited, error) {
	spec := os.Getenv(EnvUpgrade)
	if spec == "" {
		return nil, nil
	}
	os.Unsetenv(EnvUpgrade)
	in := &Inherited{Listeners: map[string]net.Listener{}, Packets: map[string]net.PacketConn{}}
	var stateFD, readyFD int
	for _, kv := range strings.Split(spec, ",") {
		k, v, _ := strings.Cut(kv, "=")
		n, err := strconv.Atoi(v)
		if err != nil || n < 3 {
			return nil, fmt.Errorf("%s: bad value %q", EnvUpgrade, kv)
		}
		switch k {
		case "state":
			stateFD = n
		case "ready":
			readyFD = n
		}
	}
	if stateFD == 0 || readyFD == 0 {
		return nil, fmt.Errorf("%s: incomplete %q", EnvUpgrade, spec)
	}
	in.ready = os.NewFile(uintptr(readyFD), "upgrade-ready")
	if inh := os.Getenv(EnvInherit); inh != "" {
		os.Unsetenv(EnvInherit)
		for _, kv := range strings.Split(inh, ",") {
			v, key, ok := strings.Cut(kv, "=")
			n, err := strconv.Atoi(v)
			if !ok || err != nil || n < 3 {
				return nil, fmt.Errorf("%s: bad entry %q", EnvInherit, kv)
			}
			f := os.NewFile(uintptr(n), "inherited:"+key)
			if strings.HasPrefix(key, "udp/") {
				pc, err := net.FilePacketConn(f)
				f.Close() // FilePacketConn dups the descriptor
				if err != nil {
					return nil, fmt.Errorf("inherited socket %s: %w", key, err)
				}
				in.Packets[key] = pc
				continue
			}
			ln, err := net.FileListener(f)
			f.Close() // FileListener dups the descriptor
			if err != nil {
				return nil, fmt.Errorf("inherited socket %s: %w", key, err)
			}
			in.Listeners[key] = ln
		}
	}
	sf := os.NewFile(uintptr(stateFD), "upgrade-state")
	b, err := io.ReadAll(io.LimitReader(sf, maxState))
	sf.Close()
	if err != nil {
		return nil, fmt.Errorf("reading upgrade state: %w", err)
	}
	in.State = b
	return in, nil
}

// Take removes and returns the inherited listener for key, if any.
func (in *Inherited) Take(key string) (net.Listener, bool) {
	if in == nil {
		return nil, false
	}
	ln, ok := in.Listeners[key]
	if ok {
		delete(in.Listeners, key)
	}
	return ln, ok
}

// TakePacket removes and returns the inherited UDP socket for key, if any.
func (in *Inherited) TakePacket(key string) (net.PacketConn, bool) {
	if in == nil {
		return nil, false
	}
	pc, ok := in.Packets[key]
	if ok {
		delete(in.Packets, key)
	}
	return pc, ok
}

// CloseUnused closes inherited sockets nothing took (listeners the new
// config no longer has).
func (in *Inherited) CloseUnused() {
	if in == nil {
		return
	}
	for k, ln := range in.Listeners {
		ln.Close()
		delete(in.Listeners, k)
	}
	for k, pc := range in.Packets {
		pc.Close()
		delete(in.Packets, k)
	}
}

// Ready tells P1 that this process serves (or why it cannot), and tells
// systemd that it is now the main process.
func (in *Inherited) Ready(err error) {
	if in == nil || in.ready == nil {
		return
	}
	if err != nil {
		fmt.Fprintf(in.ready, "%s\n", strings.ReplaceAll(err.Error(), "\n", " "))
	} else {
		notify(fmt.Sprintf("MAINPID=%d\nREADY=1", os.Getpid()))
		fmt.Fprintln(in.ready, "ready")
	}
	in.ready.Close()
	in.ready = nil
}
