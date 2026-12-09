package lists

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

// A small gzip file must not decompress without bound (zip bomb): the
// list is hash-pinned on the agent, but CI also parses unverified remote
// releases (build --previous, diff) and third-party feeds.
func TestGzipBombCapped(t *testing.T) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	line := []byte(strings.Repeat(" ", 1023) + "\n")
	for range 4096 { // 4 MiB of blank lines
		zw.Write(line)
	}
	zw.Close()
	_, _, err := ParseWithOptions("bomb", bytes.NewReader(buf.Bytes()), ParseOptions{MaxDecompressedSize: 1 << 20})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	// Exactly at the limit is fine.
	l, _, err := ParseWithOptions("ok", bytes.NewReader(buf.Bytes()), ParseOptions{MaxDecompressedSize: 4 << 20})
	if err != nil || l.Len() != 0 {
		t.Fatalf("at limit: %v %d", err, l.Len())
	}
}
