package haproxy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ensureSecureDir creates dir (0755) if needed and checks that nobody but
// root (or the agent's own user) can change what is in it. nfsync runs
// `haproxy -c` on, and HAProxy loads, the files in the config directory as
// root, and both follow the "current" symlink: anyone who can write the
// directory, or replace it through a writable ancestor, can make root load a
// config of their choosing (lua-load, external-check command) or redirect
// the swaps and the pruning. So every path component, and every symlink on
// the way, must be owned by root or the effective user, and must not be
// writable by group or others. Ancestors may be world-writable with the
// sticky bit (like /tmp): there an entry can only be replaced by its owner.
// The directory itself must not be group- or world-writable at all.
func ensureSecureDir(dir string) error {
	dir = filepath.Clean(dir)
	// Check the nearest existing ancestor before creating anything in it.
	p := dir
	for {
		_, err := os.Lstat(p)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	if p != dir {
		if err := checkSecurePath(p, true); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return checkSecurePath(dir, false)
}

// checkSecurePath checks p (see ensureSecureDir). sticky allows p itself to
// be world-writable with the sticky bit (when it is an ancestor).
func checkSecurePath(p string, sticky bool) error {
	euid := uint32(os.Geteuid())
	owner := func(fi fs.FileInfo) (uint32, bool) {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return st.Uid, true
	}
	check := func(path string, fi fs.FileInfo, allowSticky bool) error {
		uid, ok := owner(fi)
		if !ok {
			return fmt.Errorf("proxy config dir: cannot read the owner of %s", path)
		}
		if uid != 0 && uid != euid {
			return fmt.Errorf("proxy config dir: %s is owned by uid %d; it and every parent must be owned by root", path, uid)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil // a symlink's own mode bits are meaningless
		}
		if fi.Mode().Perm()&0o022 != 0 && !(allowSticky && fi.Mode()&fs.ModeSticky != 0) {
			return fmt.Errorf("proxy config dir: %s is writable by group or others (mode %04o); "+
				"it and every parent must be writable only by root (e.g. chmod go-w)", path, fi.Mode().Perm())
		}
		return nil
	}
	// Each component of the path as given, symlinks included (not followed),
	// then each component of the resolved path.
	walk := func(path string) error {
		path = filepath.Clean(path)
		for cur := path; ; cur = filepath.Dir(cur) {
			fi, err := os.Lstat(cur)
			if err != nil {
				return err
			}
			if err := check(cur, fi, cur != path || sticky); err != nil {
				return err
			}
			if cur == filepath.Dir(cur) {
				return nil
			}
		}
	}
	if err := walk(p); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return err
	}
	if real != filepath.Clean(p) {
		return walk(real)
	}
	return nil
}
