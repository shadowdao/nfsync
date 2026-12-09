package state

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func bundle(version uint64, lists ...string) Bundle {
	b := Bundle{
		Manifest:    []byte(`{"version":` + strconv.FormatUint(version, 10) + `}`),
		Signature:   []byte(`{"key_id":"k","sig":"x"}`),
		Lists:       map[string][]byte{},
		Version:     version,
		Environment: "prod",
		Generation:  version * 10,
		AppliedAt:   time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
	}
	for _, l := range lists {
		b.Lists[sha256Hex([]byte(l))] = []byte(l)
	}
	return b
}

func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestOpenCreatesDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Dir())
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("stat: %v mode %v", err, fi.Mode())
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Errorf("Load on empty = %v", err)
	}
	if v, ok, err := s.LastVersion(); v != 0 || ok || err != nil {
		t.Errorf("LastVersion = %d %v %v", v, ok, err)
	}
	if _, err := Open(""); err == nil {
		t.Error("empty dir: want error")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(7, "10.0.0.0/8\n", "2001:db8::/32\n")
	if err := s.Save(b); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Manifest, b.Manifest) || !bytes.Equal(got.Signature, b.Signature) {
		t.Error("manifest/signature mismatch")
	}
	if got.Version != 7 || got.Environment != "prod" || got.Generation != 70 || !got.AppliedAt.Equal(b.AppliedAt) {
		t.Errorf("metadata = %+v", got)
	}
	if len(got.Lists) != 2 {
		t.Fatalf("lists = %d", len(got.Lists))
	}
	for h, data := range b.Lists {
		if !bytes.Equal(got.Lists[h], data) {
			t.Errorf("list %s mismatch", h)
		}
	}
	if v, ok, err := s.LastVersion(); v != 7 || !ok || err != nil {
		t.Errorf("LastVersion = %d %v %v", v, ok, err)
	}

	// File modes.
	for _, n := range []string{"state.json", "lists"} {
		fi, err := os.Stat(filepath.Join(s.Dir(), n))
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %v", n, fi.Mode().Perm())
		}
	}

	// A second save replaces the first and removes its manifest files.
	b2 := bundle(8, "10.0.0.0/8\n")
	b2.AppliedAt = time.Time{}
	if err := s.Save(b2); err != nil {
		t.Fatal(err)
	}
	got, err = s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 8 || len(got.Lists) != 1 || got.AppliedAt.IsZero() {
		t.Errorf("second bundle = %+v", got)
	}
	var manifests int
	for _, n := range listFiles(t, s.Dir()) {
		if strings.HasPrefix(n, "manifest.") {
			manifests++
		}
	}
	if manifests != 2 {
		t.Errorf("want 2 manifest files (json+sig), have %v", listFiles(t, s.Dir()))
	}
	// Old list still cached until pruned.
	if len(listFiles(t, filepath.Join(s.Dir(), "lists"))) != 2 {
		t.Error("old list should remain until PruneLists")
	}
}

func TestSaveRejectsBadInput(t *testing.T) {
	s, _ := Open(t.TempDir())
	b := bundle(1, "x")
	b.Lists[strings.Repeat("0", 64)] = []byte("not matching")
	if err := s.Save(b); err == nil {
		t.Error("hash mismatch: want error")
	}
	b = bundle(1)
	b.Lists["../../etc/passwd"] = nil
	if err := s.Save(b); err == nil {
		t.Error("bad hash key: want error")
	}
	b = bundle(1)
	b.Manifest = nil
	if err := s.Save(b); err == nil {
		t.Error("empty manifest: want error")
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Errorf("failed saves must not commit: %v", err)
	}
}

func TestCrashLeftovers(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if err := s.Save(bundle(3, "a\n")); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash mid-Save of version 4: temp files, a fully written
	// new list and manifest, but no new state.json.
	os.WriteFile(filepath.Join(dir, ".tmp-state.json-123"), []byte(`{"version":4`), 0o600)
	os.WriteFile(filepath.Join(dir, "lists", ".tmp-abc-1"), []byte("partial"), 0o600)
	newList := []byte("b\n")
	os.WriteFile(filepath.Join(dir, "lists", sha256Hex(newList)), newList, 0o600)
	m := []byte(`{"version":4}`)
	os.WriteFile(filepath.Join(dir, "manifest."+sha256Hex(m)+".json"), m, 0o600)

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "lists")} {
		for _, n := range listFiles(t, d) {
			if strings.HasPrefix(n, ".tmp-") {
				t.Errorf("temp file %s not cleaned", n)
			}
		}
	}
	got, err := s2.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 3 {
		t.Errorf("version = %d, want old committed 3", got.Version)
	}
	// The next successful save cleans the orphaned manifest; prune cleans the list.
	if err := s2.Save(bundle(5, "a\n")); err != nil {
		t.Fatal(err)
	}
	if err := s2.PruneLists(nil); err != nil {
		t.Fatal(err)
	}
	if n := listFiles(t, filepath.Join(dir, "lists")); !slices.Equal(n, []string{sha256Hex([]byte("a\n"))}) {
		t.Errorf("lists after prune = %v", n)
	}
	for _, n := range listFiles(t, dir) {
		if strings.Contains(n, sha256Hex(m)) {
			t.Errorf("orphan manifest %s not removed", n)
		}
	}
}

func TestHashMismatchDetected(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	b := bundle(1, "10.0.0.0/8\n")
	if err := s.Save(b); err != nil {
		t.Fatal(err)
	}
	var h string
	for k := range b.Lists {
		h = k
	}
	lp := filepath.Join(dir, "lists", h)
	os.WriteFile(lp, []byte("0.0.0.0/0\n"), 0o600)
	if _, err := s.Load(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Load with corrupt list = %v", err)
	}
	if _, err := s.GetList(h); !errors.Is(err, ErrCorrupt) {
		t.Errorf("GetList = %v", err)
	}
	if _, err := os.Stat(lp); !os.IsNotExist(err) {
		t.Error("corrupt list should be removed by GetList")
	}
	if _, err := s.GetList(h); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetList after removal = %v", err)
	}
	// Re-saving repairs it.
	if err := s.Save(b); err != nil {
		t.Fatal(err)
	}
	if data, err := s.GetList(h); err != nil || string(data) != "10.0.0.0/8\n" {
		t.Errorf("GetList after repair = %q %v", data, err)
	}

	// Corrupt manifest.
	mp := filepath.Join(dir, "manifest."+sha256Hex(b.Manifest)+".json")
	os.WriteFile(mp, []byte(`{"version":999}`), 0o600)
	if _, err := s.Load(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Load with corrupt manifest = %v", err)
	}
	os.Remove(mp)
	if _, err := s.Load(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Load with missing manifest = %v", err)
	}

	// Corrupt state.json.
	os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"format":1,"bogus":true}`), 0o600)
	if _, err := s.Load(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Load with bad state.json = %v", err)
	}
	if _, _, err := s.LastVersion(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("LastVersion with bad state.json = %v", err)
	}
	if err := s.PruneLists(nil); err == nil {
		t.Error("PruneLists with unreadable record should refuse")
	}
}

func TestGetPutList(t *testing.T) {
	s, _ := Open(t.TempDir())
	data := []byte("192.0.2.0/24\n")
	h := sha256Hex(data)
	if _, err := s.GetList(h); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetList missing = %v", err)
	}
	if _, err := s.GetList("../state.json"); err == nil {
		t.Error("invalid hash: want error")
	}
	if err := s.PutList(h, []byte("other")); err == nil {
		t.Error("PutList mismatch: want error")
	}
	if err := s.PutList(h, data); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetList(h); err != nil || !bytes.Equal(got, data) {
		t.Errorf("GetList = %q %v", got, err)
	}
}

func TestPruneLists(t *testing.T) {
	s, _ := Open(t.TempDir())
	if err := s.Save(bundle(1, "committed\n")); err != nil {
		t.Fatal(err)
	}
	keep := []byte("keep\n")
	drop := []byte("drop\n")
	s.PutList(sha256Hex(keep), keep)
	s.PutList(sha256Hex(drop), drop)
	os.WriteFile(filepath.Join(s.Dir(), "lists", "README"), []byte("not a hash"), 0o600)

	if err := s.PruneLists([]string{sha256Hex(keep)}); err != nil {
		t.Fatal(err)
	}
	got := listFiles(t, filepath.Join(s.Dir(), "lists"))
	want := []string{"README", sha256Hex([]byte("committed\n")), sha256Hex(keep)}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("after prune = %v, want %v", got, want)
	}
}

func TestCheckVersion(t *testing.T) {
	const a, b = "aaaa", "bbbb" // manifest hashes
	tests := []struct {
		last     uint64
		lastSHA  string
		haveLast bool
		next     uint64
		nextSHA  string
		force    bool
		want     error // nil: accepted
	}{
		{0, "", false, 1, a, false, nil},
		{0, "", false, 0, a, false, nil},
		{100, a, false, 1, b, false, nil}, // no last: anything goes
		{5, a, true, 6, b, false, nil},
		{5, a, true, 5, a, false, nil},      // re-apply of the same manifest
		{5, a, true, 5, "AAAA", false, nil}, // hash case does not matter
		{5, a, true, 5, b, false, ErrVersionReused},
		{5, a, true, 5, b, true, nil},   // local force
		{5, "", true, 5, b, false, nil}, // no recorded hash: accept and record
		{5, a, true, 4, a, false, ErrRollback},
		{5, a, true, 4, b, true, nil},
		{5, a, true, 0, b, false, ErrRollback},
	}
	for _, tt := range tests {
		err := CheckVersion(Applied{tt.last, tt.lastSHA}, tt.haveLast, Applied{tt.next, tt.nextSHA}, tt.force)
		if (err == nil) != (tt.want == nil) || (err != nil && !errors.Is(err, tt.want)) {
			t.Errorf("CheckVersion(%d/%s,%v,%d/%s,%v) = %v, want %v", tt.last, tt.lastSHA, tt.haveLast, tt.next, tt.nextSHA, tt.force, err, tt.want)
		}
	}
}

// LastApplied returns the committed version with its manifest hash, so a
// restarted agent still knows which bytes a version stands for.
func TestLastApplied(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.LastApplied(); ok || err != nil {
		t.Fatalf("empty store: ok %v err %v", ok, err)
	}
	m := []byte(`{"version":9}`)
	if err := s.Save(Bundle{Manifest: m, Signature: []byte("sig"), Version: 9}); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	last, ok, err := s2.LastApplied()
	if err != nil || !ok || last.Version != 9 || last.ManifestSHA256 != sha256Hex(m) {
		t.Fatalf("LastApplied = %+v %v %v", last, ok, err)
	}
}
