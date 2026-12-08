package lists

import (
	"bytes"
	"compress/gzip"
	"errors"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func strs(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func mustParse(t *testing.T, in string) List {
	t.Helper()
	l, w, err := Parse("t", strings.NewReader(in))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(w) != 0 {
		t.Fatalf("unexpected warnings: %v", w)
	}
	return l
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		name   string
		in     []string
		v4, v6 []string
	}{
		{"empty", nil, nil, nil},
		{"dedupe", []string{"10.0.0.1/32", "10.0.0.1/32", "10.0.0.1/32"}, []string{"10.0.0.1/32"}, nil},
		{"containment", []string{"10.1.2.3/32", "10.0.0.0/8", "10.200.0.0/16", "11.0.0.1/32"}, []string{"10.0.0.0/8", "11.0.0.1/32"}, nil},
		{"contained before container in input", []string{"10.0.0.0/24", "10.0.0.5/32", "9.0.0.0/8", "10.0.0.0/16"}, []string{"9.0.0.0/8", "10.0.0.0/16"}, nil},
		{"adjacent merge", []string{"10.0.0.128/25", "10.0.0.0/25"}, []string{"10.0.0.0/24"}, nil},
		{"not siblings", []string{"10.0.0.128/25", "10.0.1.0/25"}, []string{"10.0.0.128/25", "10.0.1.0/25"}, nil},
		{"multi-level merge", []string{"10.0.0.0/25", "10.0.0.128/26", "10.0.0.192/27", "10.0.0.224/28", "10.0.0.240/28"}, []string{"10.0.0.0/24"}, nil},
		{"merge four /26", []string{"10.0.0.192/26", "10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26"}, []string{"10.0.0.0/24"}, nil},
		{"hosts merge to /30", []string{"10.0.0.0/32", "10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32"}, []string{"10.0.0.0/30", "10.0.0.4/32"}, nil},
		{"merge to default", []string{"0.0.0.0/1", "128.0.0.0/1"}, []string{"0.0.0.0/0"}, nil},
		{"mixed families", []string{"2001:db8::/33", "10.0.0.0/8", "2001:db8:8000::/33", "::1/128"}, []string{"10.0.0.0/8"}, []string{"::1/128", "2001:db8::/32"}},
		{"host bits masked", []string{"10.0.0.1/8"}, []string{"10.0.0.0/8"}, nil},
		{"mapped", []string{"::ffff:1.2.3.4/128", "::ffff:10.0.0.0/104"}, []string{"1.2.3.4/32", "10.0.0.0/8"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := pfx(tt.in...)
			orig := slices.Clone(in)
			l := Normalize(in)
			if !slices.Equal(in, orig) {
				t.Errorf("input modified")
			}
			if got := strs(l.V4); !slices.Equal(got, nonNil(tt.v4)) {
				t.Errorf("v4 = %v, want %v", got, tt.v4)
			}
			if got := strs(l.V6); !slices.Equal(got, nonNil(tt.v6)) {
				t.Errorf("v6 = %v, want %v", got, tt.v6)
			}
		})
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// TestNormalizeEquivalence checks against a brute-force address set on a
// small address space.
func TestNormalizeEquivalence(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for iter := 0; iter < 200; iter++ {
		var in []netip.Prefix
		want := map[uint32]bool{}
		for i := 0; i < 1+r.IntN(30); i++ {
			bits := 24 + r.IntN(9)
			a := netip.AddrFrom4([4]byte{10, 0, 0, byte(r.IntN(256))})
			p := netip.PrefixFrom(a, bits).Masked()
			in = append(in, p)
			for x := 0; x < 256; x++ {
				if p.Contains(netip.AddrFrom4([4]byte{10, 0, 0, byte(x)})) {
					want[uint32(x)] = true
				}
			}
		}
		l := Normalize(in)
		for x := 0; x < 256; x++ {
			a := netip.AddrFrom4([4]byte{10, 0, 0, byte(x)})
			got := slices.ContainsFunc(l.V4, func(p netip.Prefix) bool { return p.Contains(a) })
			if got != want[uint32(x)] {
				t.Fatalf("iter %d: %s covered=%v want %v (in=%v out=%v)", iter, a, got, want[uint32(x)], in, l.V4)
			}
		}
		// Minimality: no overlaps, no mergeable siblings, sorted.
		for i := 1; i < len(l.V4); i++ {
			a, b := l.V4[i-1], l.V4[i]
			if comparePrefix(a, b) >= 0 || a.Overlaps(b) {
				t.Fatalf("not sorted/disjoint: %v", l.V4)
			}
			if _, ok := siblingParent(a, b); ok {
				t.Fatalf("unmerged siblings %v %v", a, b)
			}
		}
		// Idempotent.
		if l2 := Normalize(slices.Clone(l.V4)); !slices.Equal(l2.V4, l.V4) {
			t.Fatalf("not idempotent")
		}
	}
}

func TestParseSample(t *testing.T) {
	f, err := os.Open("testdata/sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, w, err := Parse("sample", f)
	if err != nil {
		t.Fatal(err)
	}
	if len(w) != 0 {
		t.Errorf("warnings: %v", w)
	}
	wantV4 := []string{"192.0.2.0/24", "198.51.100.7/32", "198.51.100.8/32", "203.0.113.0/24"}
	if got := strs(l.V4); !slices.Equal(got, wantV4) {
		t.Errorf("v4 = %v, want %v", got, wantV4)
	}
	if got := strs(l.V6); !slices.Equal(got, []string{"2001:db8::/32"}) {
		t.Errorf("v6 = %v", got)
	}
}

func TestParseCommentsAndWhitespace(t *testing.T) {
	in := "\xef\xbb\xbf# header\r\n\r\n   \t\n  10.0.0.1   # note with 1.2.3.4 inside\r\n#10.9.9.9\n10.0.0.2#tight note\n\t2001:db8::1\n"
	l := mustParse(t, in)
	if got := strs(l.V4); !slices.Equal(got, []string{"10.0.0.1/32", "10.0.0.2/32"}) {
		t.Errorf("v4 = %v", got)
	}
	if got := strs(l.V6); !slices.Equal(got, []string{"2001:db8::1/128"}) {
		t.Errorf("v6 = %v", got)
	}
}

func TestParseGzip(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write([]byte("10.0.0.0/25\n10.0.0.128/25 # half\n2001:db8::/64\n"))
	zw.Close()
	l, _, err := Parse("gz", &buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := strs(l.V4); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("v4 = %v", got)
	}
	if l.Len() != 2 {
		t.Errorf("Len = %d", l.Len())
	}

	// Truncated gzip is an error, not a silently short list.
	var buf2 bytes.Buffer
	zw = gzip.NewWriter(&buf2)
	zw.Write([]byte(strings.Repeat("10.0.0.1\n", 1000)))
	zw.Close()
	trunc := buf2.Bytes()[:buf2.Len()-10]
	if _, _, err := Parse("gz", bytes.NewReader(trunc)); err == nil {
		t.Error("truncated gzip: want error")
	}
}

func TestParseMalformed(t *testing.T) {
	in := strings.Join([]string{
		"# ok",
		"10.0.0.1",          // 2 ok
		"10.0.0.256",        // 3 bad
		"hello",             // 4 bad
		"10.0.0.0/33",       // 5 bad
		"fe80::1%eth0",      // 6 zone
		"10.0.0.1 10.0.0.2", // 7 two tokens
		"::ffff:1.2.3.4/64", // 8 short mapped
		"2001:db8::/48",     // 9 ok
		"1.2.3.4/",          // 10 bad
	}, "\n")
	_, _, err := Parse("bad.txt", strings.NewReader(in))
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("want *ParseError, got %v", err)
	}
	var lines []int
	for _, l := range pe.Lines {
		lines = append(lines, l.Line)
	}
	if want := []int{3, 4, 5, 6, 7, 8, 10}; !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
	msg := err.Error()
	for _, s := range []string{"bad.txt:3:", `"10.0.0.256"`, "bad.txt:4:", `"hello"`, "bad.txt:6: zoned", "bad.txt:10:"} {
		if !strings.Contains(msg, s) {
			t.Errorf("error %q missing %q", msg, s)
		}
	}
}

func TestParseErrorCap(t *testing.T) {
	in := strings.Repeat("bogus\n", 50)
	_, _, err := Parse("x", strings.NewReader(in))
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatal(err)
	}
	if pe.Total != 50 || len(pe.Lines) != DefaultMaxErrors {
		t.Errorf("Total=%d listed=%d", pe.Total, len(pe.Lines))
	}
	if !strings.Contains(err.Error(), "and 30 more") {
		t.Errorf("error: %v", err)
	}
	_, _, err = ParseWithOptions("x", strings.NewReader(in), ParseOptions{MaxErrors: 3})
	if errors.As(err, &pe); len(pe.Lines) != 3 {
		t.Errorf("listed=%d", len(pe.Lines))
	}
}

func TestParseNonCanonical(t *testing.T) {
	in := "# x\n10.0.0.1/8\n"
	l, w, err := Parse("nc", strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := strs(l.V4); !slices.Equal(got, []string{"10.0.0.0/8"}) {
		t.Errorf("v4 = %v", got)
	}
	if len(w) != 1 || w[0].Line != 2 || !strings.HasPrefix(w[0].String(), "nc:2: host bits set") {
		t.Errorf("warnings = %v", w)
	}

	_, _, err = ParseWithOptions("nc", strings.NewReader(in), ParseOptions{Strict: true})
	if err == nil || !strings.Contains(err.Error(), "nc:2: host bits set (did you mean 10.0.0.0/8?)") {
		t.Errorf("strict: %v", err)
	}
}

func TestParseMapped(t *testing.T) {
	l := mustParse(t, "::ffff:192.0.2.1\n::ffff:192.0.2.0/120\n::ffff:0:0/96\n")
	if got := strs(l.V4); !slices.Equal(got, []string{"0.0.0.0/0"}) {
		t.Errorf("v4 = %v", got)
	}
	if len(l.V6) != 0 {
		t.Errorf("v6 = %v", l.V6)
	}
	l = mustParse(t, "::ffff:192.0.2.1\n")
	if got := strs(l.V4); !slices.Equal(got, []string{"192.0.2.1/32"}) {
		t.Errorf("v4 = %v", got)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	l := Normalize(pfx("10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32", "::1/128"))
	out := Format(l)
	want := "10.0.0.0/8\n192.0.2.7/32\n::1/128\n2001:db8::/32\n"
	if string(out) != want {
		t.Errorf("Format = %q, want %q", out, want)
	}
	l2 := mustParse(t, string(out))
	if !slices.Equal(l.V4, l2.V4) || !slices.Equal(l.V6, l2.V6) {
		t.Errorf("round trip: %v != %v", l, l2)
	}
	if !bytes.Equal(Format(l2), out) {
		t.Error("Format not stable")
	}
	if len(Format(List{})) != 0 {
		t.Error("empty list should format to nothing")
	}
	if got := mustParse(t, ""); got.Len() != 0 {
		t.Error("empty parse")
	}

	// Random round trip.
	r := rand.New(rand.NewPCG(3, 4))
	big := Normalize(randomPrefixes(r, 5000))
	big2 := mustParse(t, string(Format(big)))
	if !slices.Equal(big.V4, big2.V4) || !slices.Equal(big.V6, big2.V6) {
		t.Error("random round trip mismatch")
	}
}

func TestSHA256Hex(t *testing.T) {
	if got := SHA256Hex([]byte("")); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("got %s", got)
	}
}

func TestContainsDefaultRoute(t *testing.T) {
	if ContainsDefaultRoute(Normalize(pfx("10.0.0.0/8", "2001:db8::/32"))) {
		t.Error("false positive")
	}
	if !ContainsDefaultRoute(Normalize(pfx("10.0.0.0/8", "::/0"))) {
		t.Error("v6 default not detected")
	}
	if !ContainsDefaultRoute(Normalize(pfx("0.0.0.0/1", "128.0.0.0/1"))) {
		t.Error("merged v4 default not detected")
	}
}

func TestDiff(t *testing.T) {
	old := Normalize(pfx("10.0.0.0/24", "10.1.0.0/16", "2001:db8::/32"))
	new := Normalize(pfx("10.0.0.0/25", "10.1.0.0/16", "192.0.2.1/32", "2001:db9::/32"))
	added, removed := Diff(old, new)
	if got := strs(added.V4); !slices.Equal(got, []string{"10.0.0.0/25", "192.0.2.1/32"}) {
		t.Errorf("added v4 = %v", got)
	}
	if got := strs(removed.V4); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("removed v4 = %v", got)
	}
	if got := strs(added.V6); !slices.Equal(got, []string{"2001:db9::/32"}) {
		t.Errorf("added v6 = %v", got)
	}
	if got := strs(removed.V6); !slices.Equal(got, []string{"2001:db8::/32"}) {
		t.Errorf("removed v6 = %v", got)
	}
	a, r := Diff(old, old)
	if a.Len() != 0 || r.Len() != 0 {
		t.Error("self diff not empty")
	}
}

func randomPrefixes(r *rand.Rand, n int) []netip.Prefix {
	out := make([]netip.Prefix, 0, n)
	for i := 0; i < n; i++ {
		if r.IntN(5) == 0 {
			var b [16]byte
			b[0], b[1] = 0x20, 0x01
			for j := 2; j < 8; j++ {
				b[j] = byte(r.IntN(256))
			}
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), 32+r.IntN(97)).Masked())
			continue
		}
		// Concentrate in 10/8 so containment and merging actually happen.
		a := netip.AddrFrom4([4]byte{10, byte(r.IntN(16)), byte(r.IntN(256)), byte(r.IntN(256))})
		out = append(out, netip.PrefixFrom(a, 16+r.IntN(17)).Masked())
	}
	return out
}

func BenchmarkNormalize50k(b *testing.B) {
	r := rand.New(rand.NewPCG(5, 6))
	in := randomPrefixes(r, 50000)
	b.ReportAllocs()
	for b.Loop() {
		Normalize(in)
	}
}

func BenchmarkParse50k(b *testing.B) {
	r := rand.New(rand.NewPCG(7, 8))
	var buf bytes.Buffer
	for _, p := range randomPrefixes(r, 50000) {
		buf.WriteString(p.String())
		buf.WriteString(" # note\n")
	}
	data := buf.Bytes()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := Parse("bench", bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

var (
	tX = time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	tY = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	tZ = time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
)

// ent builds an Entry from "prefix" or "prefix@expiry" where expiry is X, Y
// or Z (see tX, tY, tZ).
func ent(s string) Entry {
	p, e, _ := strings.Cut(s, "@")
	var exp time.Time
	switch e {
	case "X":
		exp = tX
	case "Y":
		exp = tY
	case "Z":
		exp = tZ
	}
	return Entry{Prefix: netip.MustParsePrefix(p), Expires: exp}
}

// entStrs renders a family of l like ent's input form.
func entStrs(l List, ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		s := p.String()
		if exp, ok := l.Expires[p]; ok {
			switch {
			case exp.Equal(tX):
				s += "@X"
			case exp.Equal(tY):
				s += "@Y"
			case exp.Equal(tZ):
				s += "@Z"
			default:
				s += "@" + exp.Format(time.RFC3339Nano)
			}
		}
		out = append(out, s)
	}
	return out
}

func TestParseExpires(t *testing.T) {
	want := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name, line string
		want       time.Time
	}{
		{"no seconds", "10.0.0.1 # expires=2026-12-09T00:00Z", want},
		{"seconds", "10.0.0.1 # expires=2026-12-09T00:00:00Z", want},
		{"offset", "10.0.0.1 # expires=2026-12-09T01:00+01:00", want},
		{"offset with seconds", "10.0.0.1 # expires=2026-12-08T19:00:00-05:00", want},
		{"fraction", "10.0.0.1 # expires=2026-12-09T00:00:00.5Z", want.Add(500 * time.Millisecond)},
		{"fraction and offset", "10.0.0.1 # expires=2026-12-09T02:00:00.000000001+02:00", want.Add(time.Nanosecond)},
		{"with note text", "10.0.0.1   # abuse ticket 42 expires=2026-12-09T00:00Z see wiki", want},
		{"tight", "10.0.0.1#expires=2026-12-09T00:00Z", want},
		{"tab separated", "10.0.0.1\t#\tticket\texpires=2026-12-09T00:00Z\r", want},
		{"not a token", "10.0.0.1 # noexpires=2026-12-09T00:00Z Expires=bogus", time.Time{}},
		{"plain note", "10.0.0.1 # expires soon", time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := mustParse(t, "# expires=garbage on a comment-only line\n  # expires=also ignored\n"+tt.line+"\n")
			if got := strs(l.V4); !slices.Equal(got, []string{"10.0.0.1/32"}) {
				t.Fatalf("v4 = %v", got)
			}
			exp, ok := l.Expires[netip.MustParsePrefix("10.0.0.1/32")]
			if tt.want.IsZero() {
				if ok || l.Expires != nil {
					t.Errorf("Expires = %v, want nil", l.Expires)
				}
				return
			}
			if !exp.Equal(tt.want) || exp.Location() != time.UTC {
				t.Errorf("expires = %v (%v), want %v UTC", exp, exp.Location(), tt.want)
			}
		})
	}
}

func TestParseExpiresMalformed(t *testing.T) {
	in := strings.Join([]string{
		"10.0.0.1 # expires=2026-12-09T00:00Z",                           // 1 ok
		"10.0.0.2 # expires=tomorrow",                                    // 2 bad value
		"10.0.0.3 # expires=2026-12-09T00:00Z expires=2026-12-10T00:00Z", // 3 duplicate
		"10.0.0.4 # expires=",                                            // 4 empty
		"10.0.0.5 # expires=2026-12-09",                                  // 5 date only
		"10.0.0.6 # expires=2026-12-09T00:00",                            // 6 no zone
		"10.0.0.7 # expires=2026-13-09T00:00Z",                           // 7 bad month
		"# expires=bogus",                                                // 8 comment-only: ignored
		"10.0.0.999 # expires=bogus",                                     // 9 bad address reported
		"10.0.0.10 # expires=0001-01-01T00:00Z",                          // 10 zero time
	}, "\n")
	_, _, err := Parse("exp.txt", strings.NewReader(in))
	var pe *ParseError
	if !errors.As(err, &pe) {
		t.Fatalf("want *ParseError, got %v", err)
	}
	var lines []int
	for _, l := range pe.Lines {
		lines = append(lines, l.Line)
	}
	if want := []int{2, 3, 4, 5, 6, 7, 9, 10}; !slices.Equal(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
	msg := err.Error()
	for _, s := range []string{
		`exp.txt:2: invalid expires= time`, `"expires=tomorrow"`,
		`exp.txt:3: more than one expires= token`,
		`exp.txt:9: invalid address`,
		`exp.txt:10: expires= time out of range`,
	} {
		if !strings.Contains(msg, s) {
			t.Errorf("error %q missing %q", msg, s)
		}
	}
}

func TestNormalizeEntries(t *testing.T) {
	tests := []struct {
		name   string
		in     []string
		v4, v6 []string
	}{
		{"empty", nil, nil, nil},
		{"permanent only", []string{"10.0.0.0/25", "10.0.0.128/25", "10.0.0.5/32"}, []string{"10.0.0.0/24"}, nil},
		{"dup permanent wins", []string{"10.0.0.1/32@X", "10.0.0.1/32", "10.0.0.1/32@Z"}, []string{"10.0.0.1/32"}, nil},
		{"dup latest wins", []string{"10.0.0.1/32@X", "10.0.0.1/32@Z", "10.0.0.1/32@Y"}, []string{"10.0.0.1/32@Z"}, nil},
		{"permanent container drops expiring", []string{"10.0.0.5/32@X", "10.0.0.0/24"}, []string{"10.0.0.0/24"}, nil},
		{"later container drops earlier", []string{"10.0.0.5/32@X", "10.0.0.0/24@Y"}, []string{"10.0.0.0/24@Y"}, nil},
		{"equal expiry container", []string{"10.0.0.5/32@Y", "10.0.0.0/24@Y"}, []string{"10.0.0.0/24@Y"}, nil},
		{"split around permanent", []string{"10.0.0.0/24@X", "10.0.0.0/26"},
			[]string{"10.0.0.0/26", "10.0.0.64/26@X", "10.0.0.128/25@X"}, nil},
		{"split around host", []string{"10.0.0.0/29@X", "10.0.0.5/32@Y"},
			[]string{"10.0.0.0/30@X", "10.0.0.4/32@X", "10.0.0.5/32@Y", "10.0.0.6/31@X"}, nil},
		{"nested three levels", []string{"10.0.0.0/24@X", "10.0.0.0/25@Y", "10.0.0.0/26"},
			[]string{"10.0.0.0/26", "10.0.0.64/26@Y", "10.0.0.128/25@X"}, nil},
		{"inner shorter-lived dropped inside split", []string{"10.0.0.0/24@Y", "10.0.0.0/25", "10.0.0.128/26@X"},
			[]string{"10.0.0.0/25", "10.0.0.128/25@Y"}, nil},
		{"holes fill container", []string{"10.0.0.0/24@X", "10.0.0.0/25", "10.0.0.128/25"}, []string{"10.0.0.0/24"}, nil},
		{"no merge across expiries", []string{"10.0.0.0/25@X", "10.0.0.128/25@Y"}, []string{"10.0.0.0/25@X", "10.0.0.128/25@Y"}, nil},
		{"no merge permanent with expiring", []string{"10.0.0.0/25", "10.0.0.128/25@Y"}, []string{"10.0.0.0/25", "10.0.0.128/25@Y"}, nil},
		{"merge equal expiry", []string{"10.0.0.0/25@Y", "10.0.0.128/26@Y", "10.0.0.192/26@Y"}, []string{"10.0.0.0/24@Y"}, nil},
		{"split pieces merge with neighbour", []string{"10.0.0.0/25@X", "10.0.0.0/26", "10.0.0.128/26@X"},
			[]string{"10.0.0.0/26", "10.0.0.64/26@X", "10.0.0.128/26@X"}, nil},
		{"mapped and masked", []string{"::ffff:10.0.0.1/128@X", "10.0.0.7/24"}, []string{"10.0.0.0/24"}, nil},
		{"v6", []string{"2001:db8::/32@X", "2001:db8::/34", "2001:db9::/32"},
			nil, []string{"2001:db8::/34", "2001:db8:4000::/34@X", "2001:db8:8000::/33@X", "2001:db9::/32"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var in []Entry
			for _, s := range tt.in {
				in = append(in, ent(s))
			}
			orig := slices.Clone(in)
			l := NormalizeEntries(in)
			if !slices.Equal(in, orig) {
				t.Errorf("input modified")
			}
			if got := entStrs(l, l.V4); !slices.Equal(got, nonNil(tt.v4)) {
				t.Errorf("v4 = %v, want %v", got, tt.v4)
			}
			if got := entStrs(l, l.V6); !slices.Equal(got, nonNil(tt.v6)) {
				t.Errorf("v6 = %v, want %v", got, tt.v6)
			}
			if !strings.Contains(strings.Join(tt.in, " "), "@") || len(l.Expires) == 0 {
				if l.Expires != nil {
					t.Errorf("Expires = %v, want nil", l.Expires)
				}
			}
		})
	}
}

func TestNormalizeEntriesInvalidAndZone(t *testing.T) {
	off := time.FixedZone("x", 3600)
	l := NormalizeEntries([]Entry{{}, {Prefix: netip.MustParsePrefix("10.0.0.1/32"), Expires: tX.In(off)}})
	exp := l.Expires[netip.MustParsePrefix("10.0.0.1/32")]
	if l.Len() != 1 || !exp.Equal(tX) || exp.Location() != time.UTC {
		t.Errorf("got %v %v", l, exp.Location())
	}
}

// TestNormalizeEntriesNoExpiry checks that without expiries the result is
// identical to Normalize.
func TestNormalizeEntriesNoExpiry(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	in := randomPrefixes(r, 20000)
	es := make([]Entry, len(in))
	for i, p := range in {
		es[i] = Entry{Prefix: p}
	}
	a, b := Normalize(in), NormalizeEntries(es)
	if !slices.Equal(a.V4, b.V4) || !slices.Equal(a.V6, b.V6) || b.Expires != nil {
		t.Error("NormalizeEntries without expiries differs from Normalize")
	}
}

// lifeAt returns whether some entry covers a at instant now, and the
// effective expiry (zero = permanent) of a: the latest among entries
// containing a.
func lifeAt(es []Entry, a netip.Addr) (time.Time, bool) {
	var best time.Time
	found := false
	for _, e := range es {
		p, ok := canonPrefix(e.Prefix)
		if !ok || !p.Contains(a) {
			continue
		}
		if !found || cmpLife(e.Expires, best) > 0 {
			best = e.Expires
		}
		found = true
	}
	return best, found
}

// TestNormalizeEntriesEquivalence compares NormalizeEntries against brute
// force on a 256-address space per family, at several instants.
func TestNormalizeEntriesEquivalence(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	exps := []time.Time{{}, tX, tY, tZ, tX.Add(time.Hour)}
	instants := []time.Time{tX.Add(-time.Hour), tX, tX.Add(30 * time.Minute), tX.Add(time.Hour), tY.Add(-1), tY, tZ, tZ.Add(time.Hour)}
	for _, v6 := range []bool{false, true} {
		addr := func(x int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, byte(x)}) }
		if v6 {
			addr = func(x int) netip.Addr {
				b := netip.MustParseAddr("2001:db8::").As16()
				b[15] = byte(x)
				return netip.AddrFrom16(b)
			}
		}
		for iter := 0; iter < 300; iter++ {
			var in []Entry
			for i := 0; i < 1+r.IntN(25); i++ {
				bits := 24 + r.IntN(9)
				if v6 {
					bits += 96
				}
				p := netip.PrefixFrom(addr(r.IntN(256)), bits).Masked()
				in = append(in, Entry{Prefix: p, Expires: exps[r.IntN(len(exps))]})
			}
			l := NormalizeEntries(in)
			out := l.V4
			if v6 {
				out = l.V6
			}
			checkInvariants(t, l)
			for x := 0; x < 256; x++ {
				a := addr(x)
				want, wantOK := lifeAt(in, a)
				var got time.Time
				gotOK := false
				for _, p := range out {
					if p.Contains(a) {
						if gotOK {
							t.Fatalf("%s covered twice: %v", a, out)
						}
						got, gotOK = l.Expires[p], true
					}
				}
				if gotOK != wantOK || (wantOK && cmpLife(got, want) != 0) {
					t.Fatalf("iter %d: %s got (%v,%v) want (%v,%v)\nin=%v\nout=%v", iter, a, got, gotOK, want, wantOK, in, entStrs(l, out))
				}
				for _, now := range instants {
					u := l.Unexpired(now)
					uout := u.V4
					if v6 {
						uout = u.V6
					}
					in := slices.ContainsFunc(uout, func(p netip.Prefix) bool { return p.Contains(a) })
					if want := wantOK && (want.IsZero() || want.After(now)); in != want {
						t.Fatalf("iter %d at %v: %s in=%v want %v", iter, now, a, in, want)
					}
				}
			}
			// Unexpired is canonical: it equals normalizing the entries still live.
			for _, now := range instants {
				var live []Entry
				for _, e := range in {
					if e.Expires.IsZero() || e.Expires.After(now) {
						live = append(live, e)
					}
				}
				u, w := l.Unexpired(now), NormalizeEntries(live)
				if !slices.Equal(u.V4, w.V4) || !slices.Equal(u.V6, w.V6) || !maps.Equal(u.Expires, w.Expires) {
					t.Fatalf("iter %d at %v: Unexpired %v != normalized live %v", iter, now, u, w)
				}
			}
			// Idempotent.
			var again []Entry
			for _, p := range append(slices.Clone(l.V4), l.V6...) {
				again = append(again, Entry{Prefix: p, Expires: l.Expires[p]})
			}
			if l2 := NormalizeEntries(again); !slices.Equal(l2.V4, l.V4) || !slices.Equal(l2.V6, l.V6) || !maps.Equal(l2.Expires, l.Expires) {
				t.Fatalf("not idempotent: %v vs %v", l, l2)
			}
		}
	}
}

// checkInvariants verifies sortedness, disjointness, masking, unmerged
// equal-expiry siblings and Expires keys.
func checkInvariants(t *testing.T, l List) {
	t.Helper()
	inList := map[netip.Prefix]bool{}
	for _, fam := range [][]netip.Prefix{l.V4, l.V6} {
		for i, p := range fam {
			inList[p] = true
			if p.Masked() != p {
				t.Fatalf("not masked: %v", p)
			}
			if exp, ok := l.Expires[p]; ok && (exp.IsZero() || exp.Location() != time.UTC) {
				t.Fatalf("bad expiry %v for %v", exp, p)
			}
			if i == 0 {
				continue
			}
			a := fam[i-1]
			if comparePrefix(a, p) >= 0 || a.Overlaps(p) {
				t.Fatalf("not sorted/disjoint: %v %v", a, p)
			}
			if _, ok := siblingParent(a, p); ok && l.Expires[a].Equal(l.Expires[p]) {
				t.Fatalf("unmerged siblings with equal expiry %v %v", a, p)
			}
		}
	}
	for p := range l.Expires {
		if !inList[p] {
			t.Fatalf("Expires key %v not in list", p)
		}
	}
	if l.Expires != nil && len(l.Expires) == 0 {
		t.Fatal("empty non-nil Expires")
	}
}

func TestUnexpiredExpired(t *testing.T) {
	l := NormalizeEntries([]Entry{
		ent("10.0.0.0/24@X"), ent("10.0.0.0/26"), ent("192.0.2.1/32@Y"),
		ent("2001:db8::/48@X"), ent("2001:db9::/48"),
	})
	tests := []struct {
		now          time.Time
		v4, v6, gone []string
		nilExpires   bool
	}{
		{tX.Add(-1), []string{"10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/25", "192.0.2.1/32"}, []string{"2001:db8::/48", "2001:db9::/48"}, nil, false},
		{tX, []string{"10.0.0.0/26", "192.0.2.1/32"}, []string{"2001:db9::/48"}, []string{"10.0.0.64/26", "10.0.0.128/25", "2001:db8::/48"}, false},
		{tY, []string{"10.0.0.0/26"}, []string{"2001:db9::/48"}, []string{"10.0.0.64/26", "10.0.0.128/25", "192.0.2.1/32", "2001:db8::/48"}, true},
	}
	for _, tt := range tests {
		u := l.Unexpired(tt.now)
		if got := strs(u.V4); !slices.Equal(got, tt.v4) {
			t.Errorf("%v: v4 = %v, want %v", tt.now, got, tt.v4)
		}
		if got := strs(u.V6); !slices.Equal(got, tt.v6) {
			t.Errorf("%v: v6 = %v, want %v", tt.now, got, tt.v6)
		}
		if (u.Expires == nil) != tt.nilExpires {
			t.Errorf("%v: Expires = %v", tt.now, u.Expires)
		}
		if got := strs(l.Expired(tt.now)); !slices.Equal(got, nonNil(tt.gone)) {
			t.Errorf("%v: Expired = %v, want %v", tt.now, got, tt.gone)
		}
	}
	if !l.Unexpired(tX).Expires[netip.MustParsePrefix("192.0.2.1/32")].Equal(tY) {
		t.Error("remaining expiry lost")
	}

	// Without expiries Unexpired returns l itself.
	p := Normalize(pfx("10.0.0.0/8"))
	if u := p.Unexpired(tZ); &u.V4[0] != &p.V4[0] || u.Expires != nil {
		t.Error("Unexpired copied a list without expiries")
	}
	if p.Expired(tZ) != nil {
		t.Error("Expired of permanent list")
	}
}

func TestFormatExpires(t *testing.T) {
	in := "10.0.0.0/24 # expires=2026-12-09T01:00+01:00\n10.0.0.0/26\n" +
		"192.0.2.1 # ticket 7 expires=2026-12-10T00:00:00.25Z\n2001:db8::/48 # expires=2026-12-09T00:00Z\n"
	l := mustParse(t, in)
	want := "10.0.0.0/26\n" +
		"10.0.0.64/26 # expires=2026-12-09T00:00:00Z\n" +
		"10.0.0.128/25 # expires=2026-12-09T00:00:00Z\n" +
		"192.0.2.1/32 # expires=2026-12-10T00:00:00.25Z\n" +
		"2001:db8::/48 # expires=2026-12-09T00:00:00Z\n"
	out := Format(l)
	if string(out) != want {
		t.Errorf("Format = %q, want %q", out, want)
	}
	l2 := mustParse(t, string(out))
	if !slices.Equal(l.V4, l2.V4) || !slices.Equal(l.V6, l2.V6) || !maps.Equal(l.Expires, l2.Expires) {
		t.Errorf("round trip: %v != %v", l, l2)
	}
	if !bytes.Equal(Format(l2), out) {
		t.Error("Format not stable")
	}

	// Random round trip with expiries.
	r := rand.New(rand.NewPCG(13, 14))
	exps := []time.Time{{}, tX, tY, tZ.Add(123456789)}
	var es []Entry
	for _, p := range randomPrefixes(r, 5000) {
		es = append(es, Entry{Prefix: p, Expires: exps[r.IntN(len(exps))]})
	}
	big := NormalizeEntries(es)
	checkInvariants(t, big)
	big2 := mustParse(t, string(Format(big)))
	if !slices.Equal(big.V4, big2.V4) || !slices.Equal(big.V6, big2.V6) || !maps.Equal(big.Expires, big2.Expires) {
		t.Error("random round trip with expiries mismatch")
	}
}

// TestNormalizeEntriesLarge is a sanity check that 100k entries with mixed
// expiries normalize quickly (the algorithm is O(n log n)).
func TestNormalizeEntriesLarge(t *testing.T) {
	es := randomEntries(rand.New(rand.NewPCG(15, 16)), 100000)
	start := time.Now()
	l := NormalizeEntries(es)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("100k entries took %v", d)
	}
	checkInvariants(t, l)
}

func randomEntries(r *rand.Rand, n int) []Entry {
	base := tX
	es := make([]Entry, 0, n)
	for _, p := range randomPrefixes(r, n) {
		var exp time.Time
		if r.IntN(2) == 0 {
			exp = base.Add(time.Duration(r.IntN(1000)) * time.Hour)
		}
		es = append(es, Entry{Prefix: p, Expires: exp})
	}
	return es
}

func BenchmarkNormalizeEntries100k(b *testing.B) {
	es := randomEntries(rand.New(rand.NewPCG(17, 18)), 100000)
	b.ReportAllocs()
	for b.Loop() {
		NormalizeEntries(es)
	}
}
