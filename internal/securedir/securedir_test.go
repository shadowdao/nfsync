package securedir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	euid := uint32(os.Geteuid())
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.Mkdir(good, 0o750); err != nil {
		t.Fatal(err)
	}
	// t.TempDir's parents may be group-writable on some systems; only
	// assert relative results when the parent chain itself passes.
	if err := Check(dir, "test", 0, euid); err != nil {
		t.Skipf("temp dir chain not secure here: %v", err)
	}
	if err := Check(good, "test", 0, euid); err != nil {
		t.Fatalf("good dir refused: %v", err)
	}
	if euid != 0 {
		if err := Check(good, "test", 0); err == nil || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("untrusted owner accepted: %v", err)
		}
	}
	bad := filepath.Join(dir, "bad")
	if err := os.Mkdir(bad, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bad, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := Check(bad, "test", 0, euid); err == nil || !strings.Contains(err.Error(), "test: ") {
		t.Fatalf("group-writable dir accepted: %v", err)
	}
	if err := Ensure(filepath.Join(dir, "new", "sub"), 0o750, "test"); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
}
