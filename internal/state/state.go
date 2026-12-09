// Package state persists the last-known-good (last applied) bundle in the
// agent's state_dir (decision D8) and implements the anti-rollback version
// check (spec 9).
//
// Layout of the state directory (all files 0600, directories 0700):
//
//	state.json                  commit record (see Record); written last
//	manifest.<sha256>.json      manifest bytes, content-addressed
//	manifest.<sha256>.sig       signature file bytes for that manifest
//	lists/<sha256>              list file bytes, content-addressed
//
// Every file is written crash-safely (temp file in the same directory,
// fsync, rename, fsync directory). Save writes list files and the manifest
// first and state.json last, so state.json only ever points at files that
// are fully on disk; a crash at any point leaves either the old or the new
// bundle committed. Leftover temp files (prefix ".tmp-") are removed by
// Open. The store is safe for concurrent use within one process; it does
// not lock against other processes.
package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// FormatVersion is the state.json format written by this package.
const FormatVersion = 1

const (
	stateFile  = "state.json"
	listsDir   = "lists"
	tmpPrefix  = ".tmp-"
	dirPerm    = 0o700
	filePerm   = 0o600
	manifestFn = "manifest.%s.json"
	sigFn      = "manifest.%s.sig"
)

var (
	// ErrNotFound is returned by Load (and GetList) when nothing is stored.
	ErrNotFound = errors.New("state: no last-known-good bundle stored")
	// ErrCorrupt is wrapped by errors about stored data that fails
	// validation (bad JSON, hash mismatch, missing referenced file).
	ErrCorrupt = errors.New("state: stored data is corrupt")
	// ErrRollback is wrapped by CheckVersion when a lower version is offered.
	ErrRollback = errors.New("config version is lower than the last applied version")
	// ErrVersionReused is wrapped by CheckVersion when the last applied
	// version is offered again with different manifest bytes.
	ErrVersionReused = errors.New("config version already applied with different content")
)

// Bundle is one applied configuration: the exact bytes that were verified
// and applied, plus metadata the caller extracted from the verified manifest.
type Bundle struct {
	// Manifest is the raw config.json bytes.
	Manifest []byte
	// Signature is the raw config.json.sig bytes.
	Signature []byte
	// Lists maps the lowercase hex sha256 of each referenced list file to
	// its raw bytes (as fetched, before parsing).
	Lists map[string][]byte
	// Version is the manifest's version (anti-rollback).
	Version uint64
	// Environment is the manifest's environment.
	Environment string
	// Generation is the applier's ruleset generation for drift detection (D9).
	Generation uint64
	// AppliedAt is when the bundle was applied; Save fills in time.Now() if zero.
	AppliedAt time.Time
}

// Record is the content of state.json.
type Record struct {
	Format          int       `json:"format"`
	Version         uint64    `json:"version"`
	AppliedAt       time.Time `json:"applied_at"`
	ManifestSHA256  string    `json:"manifest_sha256"`
	SignatureSHA256 string    `json:"signature_sha256"`
	Environment     string    `json:"environment"`
	Generation      uint64    `json:"generation"`
	// Lists are the sha256 of the list files in the bundle, sorted.
	Lists []string `json:"lists"`
}

// Store is a state directory.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open opens (creating with mode 0700 if missing) the state directory dir
// and its lists/ subdirectory, checks that only root or the agent's user
// can change them (see checkSecureDir), and removes temp files left by an
// interrupted write.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("state: empty state directory")
	}
	for _, d := range []string{dir, filepath.Join(dir, listsDir)} {
		if err := os.MkdirAll(d, dirPerm); err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
	}
	for _, d := range []string{dir, filepath.Join(dir, listsDir)} {
		if err := checkSecureDir(d); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir}
	for _, d := range []string{dir, filepath.Join(dir, listsDir)} {
		if err := removeTemps(d); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// checkSecureDir refuses a state directory that someone other than root or
// the agent's own user could change. Whoever can write it can delete or
// replace state.json, which resets anti-rollback (an older, validly signed
// manifest that has not expired would be accepted again) or removes the
// last-known-good. dir, every ancestor and every symlink on the way (as
// given and as resolved) must be owned by root or the effective user;
// dir must not be writable by group or others, and an ancestor only if it
// has the sticky bit (like /tmp, where an entry can only be replaced by its
// owner).
func checkSecureDir(dir string) error {
	euid := uint32(os.Geteuid())
	check := func(path string, fi fs.FileInfo, isDir bool) error {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("state: cannot read the owner of %s", path)
		}
		if st.Uid != 0 && st.Uid != euid {
			return fmt.Errorf("state: %s is owned by uid %d; the state directory and its parents must be owned by root or the agent's user", path, st.Uid)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil // a symlink's own mode bits are meaningless
		}
		if fi.Mode().Perm()&0o022 != 0 && (isDir || fi.Mode()&fs.ModeSticky == 0) {
			return fmt.Errorf("state: %s is writable by group or others (mode %04o); the state directory must be writable only by its owner (chmod go-w)", path, fi.Mode().Perm())
		}
		return nil
	}
	walk := func(p string) error {
		p = filepath.Clean(p)
		for cur := p; ; cur = filepath.Dir(cur) {
			fi, err := os.Lstat(cur)
			if err != nil {
				return fmt.Errorf("state: %w", err)
			}
			if err := check(cur, fi, cur == p); err != nil {
				return err
			}
			if cur == filepath.Dir(cur) {
				return nil
			}
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if err := walk(abs); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if real != abs {
		return walk(real)
	}
	return nil
}

// Dir returns the state directory.
func (s *Store) Dir() string { return s.dir }

// Save commits b as the last-known-good bundle. List files are written
// first (skipped if already present with the correct content), then the
// manifest and signature, then state.json. Manifest and signature files of
// the previous bundle are removed after the commit; cached lists are kept
// until PruneLists.
func (s *Store) Save(b Bundle) error {
	if len(b.Manifest) == 0 {
		return errors.New("state: save: empty manifest")
	}
	if len(b.Signature) == 0 {
		return errors.New("state: save: empty signature")
	}
	hashes := make([]string, 0, len(b.Lists))
	for h, data := range b.Lists {
		if !validHash(h) {
			return fmt.Errorf("state: save: invalid list hash %q", h)
		}
		if got := sha256Hex(data); got != h {
			return fmt.Errorf("state: save: list content hash %s does not match key %s", got, h)
		}
		hashes = append(hashes, h)
	}
	slices.Sort(hashes)
	appliedAt := b.AppliedAt
	if appliedAt.IsZero() {
		appliedAt = time.Now()
	}
	rec := Record{
		Format:          FormatVersion,
		Version:         b.Version,
		AppliedAt:       appliedAt.UTC(),
		ManifestSHA256:  sha256Hex(b.Manifest),
		SignatureSHA256: sha256Hex(b.Signature),
		Environment:     b.Environment,
		Generation:      b.Generation,
		Lists:           hashes,
	}
	recBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	recBytes = append(recBytes, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	ld := filepath.Join(s.dir, listsDir)
	for _, h := range hashes {
		if existing, err := os.ReadFile(filepath.Join(ld, h)); err == nil && sha256Hex(existing) == h {
			continue
		}
		if err := writeFileAtomic(ld, h, b.Lists[h]); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(s.dir, fmt.Sprintf(manifestFn, rec.ManifestSHA256), b.Manifest); err != nil {
		return err
	}
	if err := writeFileAtomic(s.dir, fmt.Sprintf(sigFn, rec.ManifestSHA256), b.Signature); err != nil {
		return err
	}
	if err := writeFileAtomic(s.dir, stateFile, recBytes); err != nil {
		return err
	}
	// Committed. Remove manifests of earlier bundles (best effort).
	s.removeStaleManifests(rec.ManifestSHA256)
	return nil
}

// Record returns the committed state.json record, or ErrNotFound.
func (s *Store) Record() (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readRecord()
}

// LastVersion returns the version of the committed bundle. ok is false (and
// err nil) when nothing is stored.
func (s *Store) LastVersion() (version uint64, ok bool, err error) {
	last, ok, err := s.LastApplied()
	return last.Version, ok, err
}

// LastApplied returns the version and manifest sha256 of the committed
// bundle, for CheckVersion. ok is false (and err nil) when nothing is
// stored.
func (s *Store) LastApplied() (last Applied, ok bool, err error) {
	rec, err := s.Record()
	if errors.Is(err, ErrNotFound) {
		return Applied{}, false, nil
	}
	if err != nil {
		return Applied{}, false, err
	}
	return Applied{Version: rec.Version, ManifestSHA256: rec.ManifestSHA256}, true, nil
}

// Load returns the committed bundle with every file re-verified against
// the hashes in state.json. It returns ErrNotFound when nothing is stored,
// and an error wrapping ErrCorrupt when a stored file is missing or does
// not match. Load does not verify the signature; the caller must (D8).
func (s *Store) Load() (*Bundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.readRecord()
	if err != nil {
		return nil, err
	}
	manifest, err := readCommitted(s.dir, fmt.Sprintf(manifestFn, rec.ManifestSHA256), rec.ManifestSHA256)
	if err != nil {
		return nil, err
	}
	sig, err := readCommitted(s.dir, fmt.Sprintf(sigFn, rec.ManifestSHA256), rec.SignatureSHA256)
	if err != nil {
		return nil, err
	}
	b := &Bundle{
		Manifest:    manifest,
		Signature:   sig,
		Lists:       make(map[string][]byte, len(rec.Lists)),
		Version:     rec.Version,
		Environment: rec.Environment,
		Generation:  rec.Generation,
		AppliedAt:   rec.AppliedAt,
	}
	for _, h := range rec.Lists {
		data, err := readCommitted(filepath.Join(s.dir, listsDir), h, h)
		if err != nil {
			return nil, err
		}
		b.Lists[h] = data
	}
	return b, nil
}

// GetList returns a cached list file by its sha256, re-verifying the hash
// on read. It returns an error wrapping ErrNotFound if the list is not
// cached and ErrCorrupt on hash mismatch (the corrupt file is removed so it
// will be fetched again).
func (s *Store) GetList(sha256hex string) ([]byte, error) {
	if !validHash(sha256hex) {
		return nil, fmt.Errorf("state: invalid list hash %q", sha256hex)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ld := filepath.Join(s.dir, listsDir)
	data, err := readVerified(ld, sha256hex, sha256hex)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: list %s not cached", ErrNotFound, sha256hex)
	case errors.Is(err, ErrCorrupt):
		os.Remove(filepath.Join(ld, sha256hex))
	}
	return data, err
}

// PutList stores a list file in the cache (content-addressed) without
// committing a bundle, e.g. right after download. It verifies that data
// hashes to sha256hex.
func (s *Store) PutList(sha256hex string, data []byte) error {
	if !validHash(sha256hex) {
		return fmt.Errorf("state: invalid list hash %q", sha256hex)
	}
	if got := sha256Hex(data); got != sha256hex {
		return fmt.Errorf("state: list content hash %s does not match %s", got, sha256hex)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(filepath.Join(s.dir, listsDir), sha256hex, data)
}

// PruneLists deletes cached list files whose hash is not in keep. Lists
// referenced by the committed state.json are always kept, as are files that
// are not named like a sha256 (except temp files, which are removed).
func (s *Store) PruneLists(keep []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keepSet := make(map[string]bool, len(keep))
	for _, h := range keep {
		keepSet[h] = true
	}
	rec, err := s.readRecord()
	switch {
	case err == nil:
		for _, h := range rec.Lists {
			keepSet[h] = true
		}
	case errors.Is(err, ErrNotFound):
	default:
		// Without a readable commit record we cannot know what is in use.
		return fmt.Errorf("state: prune: %w", err)
	}
	ld := filepath.Join(s.dir, listsDir)
	entries, err := os.ReadDir(ld)
	if err != nil {
		return fmt.Errorf("state: prune: %w", err)
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, tmpPrefix) || (validHash(name) && !keepSet[name]) {
			if err := os.Remove(filepath.Join(ld, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("state: prune: %w", errors.Join(errs...))
	}
	return syncDir(ld)
}

// Applied identifies a manifest for CheckVersion: its version and the
// lowercase hex sha256 of its bytes.
type Applied struct {
	Version        uint64
	ManifestSHA256 string
}

// CheckVersion implements anti-rollback (spec 9, D5, D23): next may be
// applied if nothing was applied before (haveLast false), if its version
// is higher than last's, if it is the same version with the same manifest
// bytes (a re-apply, e.g. after a restart or with a new signature), or if
// force is set by local operator action. A lower version returns an error
// wrapping ErrRollback; the same version with different bytes one wrapping
// ErrVersionReused, so a version number names exactly one manifest. A last
// record without a manifest hash accepts an equal version (the caller then
// records the hash).
func CheckVersion(last Applied, haveLast bool, next Applied, force bool) error {
	switch {
	case !haveLast || force || next.Version > last.Version:
		return nil
	case next.Version < last.Version:
		return fmt.Errorf("%w: offered %d, last applied %d (use a local force to override)", ErrRollback, next.Version, last.Version)
	case last.ManifestSHA256 == "" || strings.EqualFold(last.ManifestSHA256, next.ManifestSHA256):
		return nil
	}
	return fmt.Errorf("%w: version %d was applied as manifest sha256 %s, offered sha256 %s; publish with a higher version (or use a local force to override)",
		ErrVersionReused, next.Version, last.ManifestSHA256, next.ManifestSHA256)
}

// readRecord reads and validates state.json. Caller holds s.mu.
func (s *Store) readRecord() (Record, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("state: %w", err)
	}
	var rec Record
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, fmt.Errorf("%w: %s: %v", ErrCorrupt, stateFile, err)
	}
	if rec.Format != FormatVersion {
		return Record{}, fmt.Errorf("%w: %s: unsupported format %d", ErrCorrupt, stateFile, rec.Format)
	}
	if !validHash(rec.ManifestSHA256) || !validHash(rec.SignatureSHA256) {
		return Record{}, fmt.Errorf("%w: %s: invalid hash", ErrCorrupt, stateFile)
	}
	for _, h := range rec.Lists {
		if !validHash(h) {
			return Record{}, fmt.Errorf("%w: %s: invalid list hash %q", ErrCorrupt, stateFile, h)
		}
	}
	return rec, nil
}

// readVerified reads dir/name and checks that its sha256 is want. A
// missing file yields an error wrapping fs.ErrNotExist; callers map it to
// ErrNotFound or ErrCorrupt. A mismatch wraps ErrCorrupt.
func readVerified(dir, name, want string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if got := sha256Hex(data); got != want {
		return nil, fmt.Errorf("%w: %s: sha256 %s, want %s", ErrCorrupt, name, got, want)
	}
	return data, nil
}

// readCommitted is readVerified for files referenced by state.json, where a
// missing file means the store is corrupt.
func readCommitted(dir, name, want string) ([]byte, error) {
	data, err := readVerified(dir, name, want)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s missing", ErrCorrupt, name)
	}
	return data, err
}

// removeStaleManifests deletes manifest/sig files other than the current
// one. Caller holds s.mu. Best effort.
func (s *Store) removeStaleManifests(current string) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	keep := map[string]bool{fmt.Sprintf(manifestFn, current): true, fmt.Sprintf(sigFn, current): true}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "manifest.") && !keep[n] {
			os.Remove(filepath.Join(s.dir, n))
		}
	}
	syncDir(s.dir)
}

// writeFileAtomic writes data to dir/name via a temp file in dir: write,
// fsync, chmod, rename, fsync dir.
func writeFileAtomic(dir, name string, data []byte) (err error) {
	f, err := os.CreateTemp(dir, tmpPrefix+name+"-*")
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("state: write %s: %w", name, err)
	}
	if err = f.Chmod(filePerm); err != nil {
		return fmt.Errorf("state: chmod %s: %w", name, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("state: fsync %s: %w", name, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("state: close %s: %w", name, err)
	}
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("state: rename %s: %w", name, err)
	}
	return syncDir(dir)
}

// syncDir fsyncs a directory so a rename or unlink in it is durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("state: fsync dir %s: %w", dir, err)
	}
	return nil
}

// removeTemps deletes leftover temp files in dir.
func removeTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("state: remove temp file: %w", err)
			}
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// validHash reports whether s is 64 lowercase hex characters. It also
// guarantees s is safe to use as a file name.
func validHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
