package handoff

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/shadowdao/nfsync/internal/securedir"
)

// WriteFile writes data to dir/name atomically: a temporary file in dir
// (O_EXCL, mode perm), fsync, rename over the target, fsync of dir. In a
// setgid directory the file takes the directory's group, so the agent can
// hand files to the proxy's group without CAP_CHOWN.
func WriteFile(dir, name string, data []byte, perm fs.FileMode) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".tmp-"+name+"-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	// The umask may have narrowed perm; the reader checks exact modes.
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// FileInfo identifies a file's content cheaply (for change polling).
type FileInfo struct {
	Ino   uint64
	Size  int64
	MTime int64
}

// TrustedUIDs are the owners accepted for the handoff directory chain and
// its files: root only. Tests that cannot run as root add their own uid.
var TrustedUIDs = []uint32{0}

func trusted(uid uint32) bool {
	for _, u := range TrustedUIDs {
		if u == uid {
			return true
		}
	}
	return false
}

// readOpts says what a reader accepts.
type readOpts struct {
	max int64
	// rootOwned requires the file to be owned by root and not writable by
	// group or others, and the directory chain to pass securedir.Check
	// with root as the only trusted owner.
	rootOwned bool
}

// readFile reads dir/name without following a symlink at the last
// component, refusing anything but a regular file and anything larger than
// o.max.
func readFile(dir, name string, o readOpts) ([]byte, FileInfo, error) {
	if o.rootOwned {
		if err := securedir.Check(dir, "handoff dir", TrustedUIDs...); err != nil {
			return nil, FileInfo{}, err
		}
	}
	p := filepath.Join(dir, name)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, FileInfo{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, FileInfo{}, err
	}
	if !fi.Mode().IsRegular() {
		return nil, FileInfo{}, fmt.Errorf("%s: not a regular file", p)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, FileInfo{}, fmt.Errorf("%s: cannot read the owner", p)
	}
	if o.rootOwned {
		if !trusted(st.Uid) {
			return nil, FileInfo{}, fmt.Errorf("%s: owned by uid %d, must be owned by root", p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, FileInfo{}, fmt.Errorf("%s: writable by group or others (mode %04o)", p, fi.Mode().Perm())
		}
	}
	if fi.Size() > o.max {
		return nil, FileInfo{}, fmt.Errorf("%s: larger than %d bytes", p, o.max)
	}
	b, err := io.ReadAll(io.LimitReader(f, o.max+1))
	if err != nil {
		return nil, FileInfo{}, err
	}
	if int64(len(b)) > o.max {
		return nil, FileInfo{}, fmt.Errorf("%s: larger than %d bytes", p, o.max)
	}
	return b, FileInfo{Ino: st.Ino, Size: fi.Size(), MTime: fi.ModTime().UnixNano()}, nil
}

// Stat returns dir/name's FileInfo without reading it (for polling).
func Stat(dir, name string) (FileInfo, error) {
	fi, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return FileInfo{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileInfo{}, errors.New("stat: no inode")
	}
	return FileInfo{Ino: st.Ino, Size: fi.Size(), MTime: fi.ModTime().UnixNano()}, nil
}

// ReadConfig reads and validates config.json from the handoff directory
// (proxy side). It returns the raw bytes (for Hash) and the config.
func ReadConfig(dir string) ([]byte, *Config, FileInfo, error) {
	b, fi, err := readFile(dir, ConfigFile, readOpts{max: MaxConfigSize, rootOwned: true})
	if err != nil {
		return nil, nil, FileInfo{}, err
	}
	c, err := Decode(b)
	if err != nil {
		return b, nil, fi, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	return b, c, fi, nil
}

// ReadFreshness reads freshness.json from the handoff directory (proxy
// side).
func ReadFreshness(dir string) (Freshness, error) {
	b, _, err := readFile(dir, FreshnessFile, readOpts{max: MaxFreshnessSize, rootOwned: true})
	if err != nil {
		return Freshness{}, err
	}
	f, err := DecodeFreshness(b)
	if err != nil {
		return Freshness{}, fmt.Errorf("%s: %w", FreshnessFile, err)
	}
	return f, nil
}

// ReadStatus reads status.json from the proxy's status directory (agent
// side). The proxy owns that directory, so no ownership is required; the
// content is treated as untrusted (DecodeStatus).
func ReadStatus(dir string) (Status, error) {
	b, _, err := readFile(dir, StatusFile, readOpts{max: MaxStatusSize})
	if err != nil {
		return Status{}, err
	}
	return DecodeStatus(b)
}
