package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

type fakeDrainer struct{ calls []string }

func (f *fakeDrainer) SetDrain(b, s string, drain bool) error {
	if b != "app" {
		return errors.New("unknown backend " + b)
	}
	op := "ready"
	if drain {
		op = "drain"
	}
	f.calls = append(f.calls, op+" "+b+"/"+s)
	return nil
}

func TestControlSocket(t *testing.T) {
	dir := t.TempDir()
	// A stale socket file is replaced.
	if err := os.WriteFile(filepath.Join(dir, ControlSocket), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := ListenControl(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, ControlSocket)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi.Mode(), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &fakeDrainer{}
	done := make(chan struct{})
	go func() { ServeControl(ctx, ln, d, slog.New(slog.NewTextHandler(io.Discard, nil))); close(done) }()

	if err := Control(dir, ControlRequest{Op: "drain", Backend: "app", Server: "s1"}); err != nil {
		t.Fatal(err)
	}
	if err := Control(dir, ControlRequest{Op: "ready", Backend: "app", Server: "s1"}); err != nil {
		t.Fatal(err)
	}
	if err := Control(dir, ControlRequest{Op: "drain", Backend: "nope", Server: "s1"}); err == nil || err.Error() != "unknown backend nope" {
		t.Errorf("unknown backend: %v", err)
	}
	if err := Control(dir, ControlRequest{Op: "explode"}); err == nil {
		t.Error("unknown op accepted")
	}
	if len(d.calls) != 2 || d.calls[0] != "drain app/s1" || d.calls[1] != "ready app/s1" {
		t.Errorf("calls: %q", d.calls)
	}
	cancel()
	<-done
	// The path stays for an upgrade's new process (which replaced it).
	if _, err := os.Stat(filepath.Join(dir, ControlSocket)); err != nil {
		t.Errorf("socket path removed on close: %v", err)
	}
}
