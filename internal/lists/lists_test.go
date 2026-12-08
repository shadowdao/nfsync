package lists

import (
	"bytes"
	"compress/gzip"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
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
