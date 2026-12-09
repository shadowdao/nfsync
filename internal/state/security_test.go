package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A state directory others can write would let them reset anti-rollback
// (delete or edit state.json) or remove the last-known-good.
func TestOpenRefusesInsecureDir(t *testing.T) {
	base := t.TempDir()

	ok := filepath.Join(base, "ok")
	if err := os.Mkdir(ok, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ok); err != nil {
		t.Fatalf("0755 dir refused: %v", err)
	}

	gw := filepath.Join(base, "group-writable")
	os.Mkdir(gw, 0o700)
	os.Chmod(gw, 0o770)
	if _, err := Open(gw); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("group-writable dir: err = %v", err)
	}

	// lists/ is checked too.
	ld := filepath.Join(base, "lists-writable")
	os.MkdirAll(filepath.Join(ld, listsDir), 0o700)
	os.Chmod(filepath.Join(ld, listsDir), 0o777)
	if _, err := Open(ld); err == nil {
		t.Error("world-writable lists/ accepted")
	}

	// A world-writable parent without the sticky bit: anyone could rename
	// the state directory away and put their own in its place.
	parent := filepath.Join(base, "open-parent")
	os.Mkdir(parent, 0o700)
	os.Chmod(parent, 0o777)
	if _, err := Open(filepath.Join(parent, "state")); err == nil {
		t.Error("state dir under a world-writable, non-sticky parent accepted")
	}
	// With the sticky bit (like /tmp) it is fine.
	sticky := filepath.Join(base, "sticky-parent")
	os.Mkdir(sticky, 0o700)
	os.Chmod(sticky, 0o777|os.ModeSticky)
	if _, err := Open(filepath.Join(sticky, "state")); err != nil {
		t.Errorf("state dir under a sticky parent refused: %v", err)
	}

	// A symlink to an insecure directory is resolved and refused.
	link := filepath.Join(base, "link")
	os.Symlink(gw, link)
	if _, err := Open(link); err == nil {
		t.Error("symlink to a group-writable dir accepted")
	}
}
