// Package file implements a source.Source backed by a local directory.
package file

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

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
	if fi, err := os.Stat(full); err == nil && fi.Size() > max {
		return nil, "", false, fmt.Errorf("source: %s is %d bytes, over the %d byte limit", rel, fi.Size(), max)
	}
	data, err := os.ReadFile(full)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, rel)
	}
	if err != nil {
		return nil, "", false, err
	}
	sum := sha256.Sum256(data)
	etag := hex.EncodeToString(sum[:])
	if lastETag != "" && etag == lastETag {
		return nil, etag, false, nil
	}
	return data, etag, true, nil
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
