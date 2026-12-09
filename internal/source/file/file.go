// Package file implements a source.Source backed by a local directory.
package file

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/shadowdao/nfsync/internal/source"
)

// Source reads objects from a base directory. The ETag is the sha256 of the
// content, so unchanged files report changed == false.
type Source struct {
	Base string
	// MaxBytes caps the size of a single object. Default 256 MiB.
	MaxBytes int64
}

// New returns a Source rooted at dir.
func New(dir string) *Source { return &Source{Base: dir} }

// Fetch implements source.Source.
func (s *Source) Fetch(ctx context.Context, p, lastETag string) ([]byte, string, bool, error) {
	return s.FetchLimit(ctx, p, lastETag, 0)
}

// FetchLimit implements source.LimitedFetcher.
func (s *Source) FetchLimit(ctx context.Context, p, lastETag string, maxBytes int64) ([]byte, string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", false, err
	}
	rel, err := CleanRel(p)
	if err != nil {
		return nil, "", false, err
	}
	full := filepath.Join(s.Base, filepath.FromSlash(rel))
	max := s.MaxBytes
	if max <= 0 {
		max = 256 << 20
	}
	max = source.EffectiveLimit(max, maxBytes)
	data, err := readRegular(full, max)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, rel)
	}
	if err != nil {
		return nil, "", false, fmt.Errorf("source: %s: %w", rel, err)
	}
	sum := sha256.Sum256(data)
	etag := hex.EncodeToString(sum[:])
	if lastETag != "" && etag == lastETag {
		return nil, etag, false, nil
	}
	return data, etag, true, nil
}

// readRegular reads at most max bytes of a regular file. Anything else
// (a FIFO would block forever, a device or a file still growing would
// exhaust memory) is refused; the size is checked on the opened file and
// enforced while reading, so a file swapped or grown after the check cannot
// get past it. Symlinks are followed: the bytes are verified by signature
// or hash either way.
func readRegular(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", fi.Mode().Type())
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%d bytes, over the %d byte limit", fi.Size(), max)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("over the %d byte limit", max)
	}
	return data, nil
}

// CleanRel validates an object path: relative, slash-separated, no "..",
// no empty or absolute components.
func CleanRel(p string) (string, error) {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return "", fmt.Errorf("source: invalid object path %q", p)
	}
	c := path.Clean(p)
	if c != p || c == "." || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("source: invalid object path %q", p)
	}
	return c, nil
}
