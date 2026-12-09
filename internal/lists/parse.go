package lists

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

// DefaultMaxErrors is the number of malformed lines reported in a ParseError
// when ParseOptions.MaxErrors is zero.
const DefaultMaxErrors = 20

// maxLineLen bounds a single line. List lines are short; anything longer is
// almost certainly not a list file.
const maxLineLen = 64 * 1024

// MaxDecompressedSize bounds the decompressed size of a gzip list file, so
// a small compressed file cannot expand without limit (a "zip bomb") in the
// agent or in CI. It matches the default per-object fetch limit of the
// sources: no plain list file can be larger either.
const MaxDecompressedSize = 256 << 20

// ErrTooLarge is wrapped by the error for a gzip list whose decompressed
// size exceeds MaxDecompressedSize.
var ErrTooLarge = errors.New("decompressed list too large")

// ParseOptions controls Parse behavior.
type ParseOptions struct {
	// Strict makes non-canonical prefixes (host bits set, e.g. 10.0.0.1/8)
	// an error. When false they are masked (10.0.0.0/8) and a Warning is
	// returned. `nfsync build` uses Strict; the agent does not, because the
	// list was already validated at build time and masking is the safe,
	// predictable interpretation.
	Strict bool
	// MaxDecompressedSize caps the decompressed size of gzip input. Zero
	// means MaxDecompressedSize.
	MaxDecompressedSize int64
	// MaxErrors caps the number of malformed lines listed in a ParseError
	// (all lines are still checked and counted). Zero means DefaultMaxErrors.
	MaxErrors int
}

// Warning is a non-fatal problem found while parsing a list file.
type Warning struct {
	// Name is the list name passed to Parse.
	Name string
	// Line is the 1-based line number.
	Line int
	// Msg describes the problem.
	Msg string
}

// String formats the warning as "name:line: msg".
func (w Warning) String() string { return fmt.Sprintf("%s:%d: %s", w.Name, w.Line, w.Msg) }

// LineError is one malformed line in a list file.
type LineError struct {
	// Line is the 1-based line number.
	Line int
	// Token is the offending text.
	Token string
	// Msg describes the problem.
	Msg string
}

// ParseError reports every malformed line of a list file (up to a cap).
type ParseError struct {
	// Name is the list name passed to Parse.
	Name string
	// Lines holds at most ParseOptions.MaxErrors entries, in line order.
	Lines []LineError
	// Total is the number of malformed lines, including those not listed.
	Total int
}

// Error lists the malformed lines as "name:line: msg: token".
func (e *ParseError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d malformed line(s)", e.Name, e.Total)
	for _, l := range e.Lines {
		fmt.Fprintf(&b, "\n  %s:%d: %s: %q", e.Name, l.Line, l.Msg, l.Token)
	}
	if more := e.Total - len(e.Lines); more > 0 {
		fmt.Fprintf(&b, "\n  ... and %d more", more)
	}
	return b.String()
}

// Parse reads a list file (spec 4.3) with default (non-strict) options and
// returns the normalized list. See ParseWithOptions.
func Parse(name string, r io.Reader) (List, []Warning, error) {
	return ParseWithOptions(name, r, ParseOptions{})
}

// ParseWithOptions reads a list file (spec 4.3) and returns the normalized
// list.
//
// Format: one entry per line; blank lines and lines starting with '#' are
// ignored; an entry may carry a trailing "# note". An entry is an IPv4 or
// IPv6 address (treated as /32 or /128) or CIDR prefix. IPv4-mapped IPv6
// addresses (::ffff:1.2.3.4, or prefixes of length >= 96) are converted to
// IPv4. Zoned addresses (fe80::1%eth0) are rejected. Gzip input is detected
// by its magic bytes and decompressed transparently.
//
// The trailing note of an entry may contain one expiry token, a
// whitespace-separated field starting with exactly "expires=" followed by an
// RFC 3339 time, with or without seconds, optional fractional seconds, and
// "Z" or a numeric offset (expires=2026-12-09T00:00Z,
// expires=2026-12-09T01:00:30.5+01:00). The time is stored in UTC in
// List.Expires. An unparsable time or a second expires= token on the same
// line is a malformed line. Comment-only lines are ignored even if they
// contain expires=. Parsing does not look at the clock: entries that have
// already expired are returned like any other (see List.Unexpired); the
// result is NormalizeEntries of the parsed entries.
//
// All malformed lines are collected into a *ParseError rather than stopping
// at the first one. I/O and gzip errors are returned as-is (wrapped with the
// name).
func ParseWithOptions(name string, r io.Reader, opts ParseOptions) (List, []Warning, error) {
	maxErrs := opts.MaxErrors
	if maxErrs <= 0 {
		maxErrs = DefaultMaxErrors
	}

	maxGz := opts.MaxDecompressedSize
	if maxGz <= 0 {
		maxGz = MaxDecompressedSize
	}

	br := bufio.NewReader(r)
	var src io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return List{}, nil, fmt.Errorf("%s: gzip: %w", name, err)
		}
		defer zr.Close()
		src = &capReader{r: zr, left: maxGz}
	}

	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 4096), maxLineLen)

	var (
		entries []Entry
		warns   []Warning
		perr    = &ParseError{Name: name}
		lineNo  int
	)
	addErr := func(token, msg string) {
		perr.Total++
		if len(perr.Lines) < maxErrs {
			perr.Lines = append(perr.Lines, LineError{Line: lineNo, Token: token, Msg: msg})
		}
	}

	for sc.Scan() {
		lineNo++
		line := sc.Bytes()
		if lineNo == 1 {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf")) // UTF-8 BOM
		}
		var note []byte
		if i := bytes.IndexByte(line, '#'); i >= 0 {
			line, note = line[:i], line[i+1:]
		}
		fields := strings.Fields(string(line))
		switch len(fields) {
		case 0:
			continue
		case 1:
		default:
			addErr(strings.Join(fields, " "), "expected one address or prefix per line (notes must start with '#')")
			continue
		}
		tok := fields[0]
		p, warn, err := parseEntry(tok, opts.Strict)
		if err != nil {
			addErr(tok, err.Error())
			continue
		}
		exp, etok, err := parseExpiry(note)
		if err != nil {
			addErr(etok, err.Error())
			continue
		}
		if warn != "" {
			warns = append(warns, Warning{Name: name, Line: lineNo, Msg: warn})
		}
		entries = append(entries, Entry{Prefix: p, Expires: exp})
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, ErrTooLarge) {
			return List{}, warns, fmt.Errorf("%s: gzip: %w (more than %d bytes)", name, ErrTooLarge, maxGz)
		}
		if errors.Is(err, bufio.ErrTooLong) {
			return List{}, warns, fmt.Errorf("%s:%d: line longer than %d bytes", name, lineNo+1, maxLineLen)
		}
		return List{}, warns, fmt.Errorf("%s: read: %w", name, err)
	}
	if perr.Total > 0 {
		return List{}, warns, perr
	}
	return NormalizeEntries(entries), warns, nil
}

// capReader reads from r and fails with ErrTooLarge once more than left
// bytes have been read.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

const expiresKey = "expires="

// expiryLayouts are the accepted RFC 3339 forms. Parsing with a layout
// whose seconds have no fraction still accepts a fraction in the input.
var expiryLayouts = []string{time.RFC3339, "2006-01-02T15:04Z07:00"}

// parseExpiry finds the expires= token in an entry's note. It returns the
// expiry in UTC (zero if there is none) or an error with the offending text.
func parseExpiry(note []byte) (time.Time, string, error) {
	if !bytes.Contains(note, []byte(expiresKey)) {
		return time.Time{}, "", nil
	}
	var (
		exp   time.Time
		found string
	)
	for _, f := range strings.Fields(string(note)) {
		v, ok := strings.CutPrefix(f, expiresKey)
		if !ok {
			continue
		}
		if found != "" {
			return time.Time{}, found + " " + f, errors.New("more than one expires= token")
		}
		found = f
		var err error
		for _, layout := range expiryLayouts {
			if exp, err = time.Parse(layout, v); err == nil {
				break
			}
		}
		if err != nil {
			return time.Time{}, f, errors.New("invalid expires= time (want RFC 3339, e.g. expires=2026-12-09T00:00Z)")
		}
		if exp.IsZero() {
			return time.Time{}, f, errors.New("expires= time out of range")
		}
		exp = exp.UTC()
	}
	return exp, "", nil
}

// parseEntry parses one address or prefix token. It returns the masked
// prefix, an optional warning, or an error.
func parseEntry(tok string, strict bool) (netip.Prefix, string, error) {
	if strings.Contains(tok, "%") {
		return netip.Prefix{}, "", errors.New("zoned addresses are not allowed")
	}
	var p netip.Prefix
	if strings.Contains(tok, "/") {
		var err error
		p, err = netip.ParsePrefix(tok)
		if err != nil {
			return netip.Prefix{}, "", errors.New("invalid prefix")
		}
	} else {
		a, err := netip.ParseAddr(tok)
		if err != nil {
			return netip.Prefix{}, "", errors.New("invalid address")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, "", errors.New("IPv4-mapped IPv6 prefix shorter than /96")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	var warn string
	if m := p.Masked(); m != p {
		if strict {
			return netip.Prefix{}, "", fmt.Errorf("host bits set (did you mean %s?)", m)
		}
		warn = fmt.Sprintf("host bits set in %s, using %s", p, m)
		p = m
	}
	return p, warn, nil
}
