package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// ControlSocket is the name of the operator control socket in the status
// directory (design note section 3.7): `nfsync proxy server drain|ready`
// talks to the running proxy through it.
const ControlSocket = "control.sock"

// Drainer is what the control socket changes: the backend manager.
type Drainer interface {
	SetDrain(backend, server string, drain bool) error
}

// ControlRequest is one request line on the control socket.
type ControlRequest struct {
	// Op is "drain" or "ready".
	Op      string `json:"op"`
	Backend string `json:"backend"`
	Server  string `json:"server"`
}

// ControlResponse is the reply line.
type ControlResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// ListenControl binds the control socket in dir, replacing a stale one (an
// upgrade's new process takes the path over while the old one still has
// its descriptor open; the old process never removes the path).
func ListenControl(dir string) (*net.UnixListener, error) {
	path := filepath.Join(dir, ControlSocket)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	old := syscall.Umask(0o177)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	return ln, nil
}

// ServeControl answers requests on ln until ctx ends. Only root and this
// process's user may use it.
func ServeControl(ctx context.Context, ln *net.UnixListener, d Drainer, log *slog.Logger) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Warn("proxy control socket: accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go serveControlConn(c, d, log)
	}
}

func serveControlConn(c *net.UnixConn, d Drainer, log *slog.Logger) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	uid, err := peerUID(c)
	if err != nil || (uid != 0 && int(uid) != os.Getuid()) {
		_ = json.NewEncoder(c).Encode(ControlResponse{Error: "permission denied"})
		return
	}
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadBytes('\n')
	if err != nil {
		return
	}
	var req ControlRequest
	resp := ControlResponse{OK: true}
	if err := json.Unmarshal(line, &req); err != nil {
		resp = ControlResponse{Error: "bad request: " + err.Error()}
	} else if err := handleControl(req, d); err != nil {
		resp = ControlResponse{Error: err.Error()}
	} else {
		log.Info("backend server "+map[string]string{"drain": "draining", "ready": "ready"}[req.Op],
			"backend", req.Backend, "server", req.Server, "uid", uid)
	}
	_ = json.NewEncoder(c).Encode(resp)
}

func handleControl(req ControlRequest, d Drainer) error {
	switch req.Op {
	case "drain", "ready":
		return d.SetDrain(req.Backend, req.Server, req.Op == "drain")
	}
	return fmt.Errorf("unknown op %q", req.Op)
}

func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if cerr != nil {
		return 0, cerr
	}
	return cred.Uid, nil
}

// Control sends req to the proxy whose status directory is dir.
func Control(dir string, req ControlRequest) error {
	c, err := net.DialTimeout("unix", filepath.Join(dir, ControlSocket), 5*time.Second)
	if err != nil {
		return fmt.Errorf("proxy control socket: %w (is nfsync-proxy running, and are you root?)", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return err
	}
	var resp ControlResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return fmt.Errorf("proxy control socket: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}
