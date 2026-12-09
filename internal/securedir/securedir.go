// Package securedir checks that nobody but trusted owners can change what
// is in a directory: every path component, and every symlink on the way,
// must be owned by a trusted uid and must not be writable by group or
// others. Ancestors may be world-writable with the sticky bit (like /tmp):
// there an entry can only be replaced by its owner.
package securedir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Ensure creates dir (mode perm) if needed and checks it with Check, with
// root and the effective user as trusted owners. label names the directory
// in errors ("proxy config dir").
func Ensure(dir string, perm fs.FileMode, label string) error {
	owners := []uint32{0, uint32(os.Geteuid())}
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
		if err := checkPath(p, true, label, owners); err != nil {
			return err
		}
		if err := os.MkdirAll(dir, perm); err != nil {
			return err
		}
	}
	return checkPath(dir, false, label, owners)
}

// Check checks that dir, every ancestor and every symlink on the way are
// owned by one of owners and not writable by group or others (ancestors may
// be sticky and world-writable). dir itself must not be group- or
// world-writable at all. label names the directory in errors.
func Check(dir string, label string, owners ...uint32) error {
	return checkPath(filepath.Clean(dir), false, label, owners)
}

// checkPath checks p. sticky allows p itself to be world-writable with the
// sticky bit (when it is an ancestor).
func checkPath(p string, sticky bool, label string, owners []uint32) error {
	trusted := func(uid uint32) bool {
		for _, o := range owners {
			if uid == o {
				return true
			}
		}
		return false
	}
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
			return fmt.Errorf("%s: cannot read the owner of %s", label, path)
		}
		if !trusted(uid) {
			return fmt.Errorf("%s: %s is owned by uid %d; it and every parent must be owned by root", label, path, uid)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil // a symlink's own mode bits are meaningless
		}
		if fi.Mode().Perm()&0o022 != 0 && !(allowSticky && fi.Mode()&fs.ModeSticky != 0) {
			return fmt.Errorf("%s: %s is writable by group or others (mode %04o); "+
				"it and every parent must be writable only by root (e.g. chmod go-w)", label, path, fi.Mode().Perm())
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
