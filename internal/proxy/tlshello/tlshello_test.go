package tlshello

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParseCryptoTLS(t *testing.T) {
	for name, c := range helloCfgs() {
		t.Run(name, func(t *testing.T) {
			b := clientHello(t, c.cfg)
			sni, err := Parse(b)
			if name == "too-long" {
				if len(b) <= MaxLen || !errors.Is(err, ErrTooLong) {
					t.Fatalf("len %d: got %q, %v; want ErrTooLong", len(b), sni, err)
				}
				// Decided from the first record and handshake headers.
				if _, err := Parse(b[:recordHeaderLen+handshakeHeaderLen]); !errors.Is(err, ErrTooLong) {
					t.Fatalf("header prefix: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if string(sni) != c.sni || (c.sni == "") != (sni == nil) {
				t.Fatalf("sni %q, want %q", sni, c.sni)
			}
			if sni != nil && subOf(sni, b) < 0 {
				t.Fatal("sni is not a sub-slice of the input")
			}
			if name == "two-records" && recordCount(b) < 2 {
				t.Fatalf("expected several records, got %d", recordCount(b))
			}
			checkPrefixes(t, b, c.sni)
		})
	}
}

func recordCount(b []byte) int {
	n := 0
	for p := 0; p < len(b); n++ {
		p += recordHeaderLen + (int(b[p+3])<<8 | int(b[p+4]))
	}
	return n
}

// checkPrefixes: every proper prefix is ErrIncomplete; appending garbage after the hello
// changes nothing.
func checkPrefixes(t *testing.T, b []byte, want string) {
	t.Helper()
	for i := range len(b) {
		if _, err := Parse(b[:i]); err != ErrIncomplete {
			t.Fatalf("prefix %d of %d: %v", i, len(b), err)
		}
	}
	for _, tail := range []string{"\x17\x03\x03\x00\x05hello", "\x00", "GET / HTTP/1.1\r\n"} {
		sni, err := Parse(append(bytes.Clone(b), tail...))
		if err != nil || string(sni) != want {
			t.Fatalf("with tail %q: %q, %v", tail, sni, err)
		}
	}
}

func TestParseResplit(t *testing.T) {
	cfgs := helloCfgs()
	splits := 0
	defer func() {
		if splits == 0 {
			t.Error("no case split the host_name")
		}
	}()
	for _, name := range []string{"tls13", "tls12", "no-sni", "two-records"} {
		b := clientHello(t, cfgs[name].cfg)
		want := cfgs[name].sni
		off := bytes.Index(b, []byte(want)) - recordHeaderLen // payload offset of the name
		for _, sizes := range [][]int{{1}, {2, 3}, {7}, {100}, {off}, {off + 1}, {off + len(want)}, {off + len(want) - 1}, {16384}} {
			if sizes[0] <= 0 {
				continue
			}
			rb := resplit(b, sizes...)
			if len(rb) > MaxLen {
				if _, err := Parse(rb); !errors.Is(err, ErrTooLong) {
					t.Errorf("%s %v: len %d: %v, want ErrTooLong", name, sizes, len(rb), err)
				}
				continue
			}
			var scratch [MaxNameLen]byte
			sni, err := Parse(rb)
			ssni, serr := ParseScratch(rb, &scratch)
			if serr != nil || string(ssni) != want {
				t.Errorf("%s %v: ParseScratch %q, %v; want %q", name, sizes, ssni, serr, want)
			}
			if errors.Is(err, ErrSplitName) {
				splits++
				if subOf(ssni, rb) >= 0 || &ssni[0] != &scratch[0] {
					t.Errorf("%s %v: split name not in scratch", name, sizes)
				}
				if want == "" || strings.Contains(string(rb), want) {
					t.Errorf("%s %v: ErrSplitName but name is contiguous", name, sizes)
				}
			} else {
				if err != nil || string(sni) != want {
					t.Errorf("%s %v: Parse %q, %v; want %q", name, sizes, sni, err, want)
				}
				if sni != nil && (subOf(sni, rb) < 0 || subOf(ssni, rb) < 0) {
					t.Errorf("%s %v: contiguous name not a sub-slice", name, sizes)
				}
			}
			for i := range len(rb) {
				if _, err := Parse(rb[:i]); err != ErrIncomplete {
					t.Fatalf("%s %v: prefix %d: %v", name, sizes, i, err)
				}
			}
		}
	}
}

func TestParseNotTLS(t *testing.T) {
	tls13 := clientHello(t, helloCfgs()["tls13"].cfg)
	withByte := func(i int, v byte) []byte { b := bytes.Clone(tls13); b[i] = v; return b }
	cases := []struct {
		name string
		in   []byte
		at   int // shortest prefix that must already give ErrNotTLS
	}{
		{"http", []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), 1},
		{"ssh", []byte("SSH-2.0-OpenSSH_9.6\r\n"), 1},
		{"proxy-v1", []byte("PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n"), 1},
		{"proxy-v2", []byte("\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c"), 1},
		{"sslv2", []byte{0x80, 0x2e, 0x01, 0x03, 0x01}, 1},
		{"alert-record", []byte{21, 3, 3, 0, 2, 2, 40}, 1},
		{"appdata-record", []byte{23, 3, 3, 0, 1, 0}, 1},
		{"major-2", withByte(1, 2), 2},
		{"minor-5", withByte(2, 5), 3},
		{"len-0", []byte{22, 3, 1, 0, 0}, 5},
		{"len-over-2^14", []byte{22, 3, 1, 0x40, 1}, 5},
		{"server-hello", withByte(5, 2), 6},
		{"hello-request", withByte(5, 0), 6},
	}
	for _, c := range cases {
		if _, err := Parse(c.in[:c.at-1]); err != ErrIncomplete {
			t.Errorf("%s: prefix %d: %v, want ErrIncomplete", c.name, c.at-1, err)
		}
		for i := c.at; i <= len(c.in); i++ {
			if _, err := Parse(c.in[:i]); !errors.Is(err, ErrNotTLS) {
				t.Errorf("%s: prefix %d: %v, want ErrNotTLS", c.name, i, err)
			}
		}
	}
}

func TestParseHandBuilt(t *testing.T) {
	long := strings.Repeat("a", 255)
	with := func(f func(*hello)) []byte { h := defHello(); f(&h); return h.bytes() }
	cases := []struct {
		name string
		in   []byte
		sni  string
		err  error
	}{
		{"no-extensions", with(func(h *hello) { h.noExt = true }), "", nil},
		{"empty-extensions", with(func(h *hello) {}), "", nil},
		{"sni", with(func(h *hello) { h.exts = sniExt(0, "example.com") }), "example.com", nil},
		{"sni-255", with(func(h *hello) { h.exts = sniExt(0, long) }), long, nil},
		{"sni-after-others", with(func(h *hello) {
			h.exts = append(append(ext(10, []byte{0, 2, 0, 29}), ext(0xff01, []byte{0})...), sniExt(0, "x.y")...)
		}), "x.y", nil},
		{"other-name-type-first", with(func(h *hello) { h.exts = sniExt(7, "zzz", 0, "a.b") }), "a.b", nil},
		{"only-other-name-type", with(func(h *hello) { h.exts = sniExt(7, "zzz") }), "", nil},
		{"trailing-dot", with(func(h *hello) { h.exts = sniExt(0, "a.b.") }), "a.b.", nil},
		{"version-ssl3-record", with(func(h *hello) { h.recVersion = [2]byte{3, 0} }), "", nil},

		{"bad-version", with(func(h *hello) { h.version = [2]byte{2, 0} }), "", ErrMalformed},
		{"session-id-33", with(func(h *hello) { h.sessionID = make([]byte, 33) }), "", ErrMalformed},
		{"no-suites", with(func(h *hello) { h.suites = nil }), "", ErrMalformed},
		{"odd-suites", with(func(h *hello) { h.suites = []byte{1, 2, 3} }), "", ErrMalformed},
		{"no-compression", with(func(h *hello) { h.comp = nil }), "", ErrMalformed},
		{"ext-len-short", with(func(h *hello) { h.exts = sniExt(0, "a"); h.extLenFix = -1 }), "", ErrMalformed},
		{"ext-len-long", with(func(h *hello) { h.exts = sniExt(0, "a"); h.extLenFix = 1 }), "", ErrMalformed},
		{"msg-len-short", with(func(h *hello) { h.exts = sniExt(0, "a"); h.msgLenFix = -2 }), "", ErrMalformed},
		{"msg-len-1", with(func(h *hello) { h.noExt = true; h.msgLenFix = -1 }), "", ErrMalformed},
		{"ext-runs-over", with(func(h *hello) { h.exts = []byte{0, 5, 0, 9, 1} }), "", ErrMalformed},
		{"ext-partial-header", with(func(h *hello) { h.exts = []byte{0, 5, 0} }), "", ErrMalformed},
		{"dup-sni-ext", with(func(h *hello) { h.exts = append(sniExt(0, "a"), sniExt(0, "a")...) }), "", ErrMalformed},
		{"dup-host-name", with(func(h *hello) { h.exts = sniExt(0, "a", 0, "b") }), "", ErrMalformed},
		{"empty-sni-ext", with(func(h *hello) { h.exts = ext(0, nil) }), "", ErrMalformed},
		{"empty-sni-list", with(func(h *hello) { h.exts = ext(0, []byte{0, 0}) }), "", ErrMalformed},
		{"sni-list-mismatch", with(func(h *hello) { h.exts = ext(0, []byte{0, 5, 0, 0, 1, 'a'}) }), "", ErrMalformed},
		{"sni-entry-over", with(func(h *hello) { h.exts = ext(0, []byte{0, 4, 0, 0, 5, 'a'}) }), "", ErrMalformed},
		{"sni-entry-short", with(func(h *hello) { h.exts = ext(0, []byte{0, 2, 0, 0}) }), "", ErrMalformed},
		{"empty-name", with(func(h *hello) { h.exts = sniExt(0, "") }), "", ErrMalformed},
		{"name-256", with(func(h *hello) { h.exts = sniExt(0, long+"a") }), "", ErrMalformed},
		{"name-nul", with(func(h *hello) { h.exts = sniExt(0, "a\x00b") }), "", ErrMalformed},
		{"name-space", with(func(h *hello) { h.exts = sniExt(0, "a b") }), "", ErrMalformed},
		{"name-ctl", with(func(h *hello) { h.exts = sniExt(0, "a\nb") }), "", ErrMalformed},
		{"name-del", with(func(h *hello) { h.exts = sniExt(0, "a\x7f") }), "", ErrMalformed},
		{"name-utf8", with(func(h *hello) { h.exts = sniExt(0, "bücher.de") }), "", ErrMalformed},
		{"huge-msg-len", []byte{22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff}, "", ErrTooLong},
	}
	for _, c := range cases {
		sni, err := Parse(c.in)
		if c.err == nil {
			if err != nil || string(sni) != c.sni || (c.sni == "") != (sni == nil) {
				t.Errorf("%s: %q, %v; want %q", c.name, sni, err, c.sni)
			}
		} else if !errors.Is(err, c.err) {
			t.Errorf("%s: %q, %v; want %v", c.name, sni, err, c.err)
		}
	}
}

func TestParseRecordLayer(t *testing.T) {
	b := clientHello(t, helloCfgs()["tls13"].cfg)
	split := resplit(b, 100)
	second := 5 + 100 // second record header
	mod := func(i int, v byte) []byte { s := bytes.Clone(split); s[i] = v; return s }
	for name, in := range map[string][]byte{
		"second-type":    mod(second, 23),
		"second-major":   mod(second+1, 2),
		"second-minor":   mod(second+2, 9),
		"second-len-0":   append(mod(second+3, 0)[:second+3], 0, 0),
		"second-len-big": append(mod(second+3, 0x41)[:second+4], 0),
	} {
		if _, err := Parse(in); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want ErrMalformed", name, err)
		}
	}
	// A hello cut into 1-byte records needs 6 bytes per byte; a 3 KiB hello does not fit.
	big := defHello()
	big.exts = append(sniExt(0, "a.b"), ext(21, make([]byte, 3000))...)
	if _, err := Parse(resplit(big.bytes(), 1)[:MaxLen]); !errors.Is(err, ErrTooLong) {
		t.Errorf("1-byte records: %v, want ErrTooLong", err)
	}
	if _, err := Parse(resplit(big.bytes(), 1)[:100]); !errors.Is(err, ErrIncomplete) {
		t.Errorf("1-byte records, prefix: %v, want ErrIncomplete", err)
	}
}

func TestErrors(t *testing.T) {
	if !errors.Is(errNameByte, ErrMalformed) || errors.Is(errNameByte, ErrNotTLS) || errors.Is(ErrMalformed, errNameByte) {
		t.Fatal("Is")
	}
	if got := errNotClientHello.Error(); got != "tlshello: not_tls: first handshake message is not a ClientHello" {
		t.Fatal(got)
	}
}

func TestParseAllocs(t *testing.T) {
	cfgs := helloCfgs()
	one := clientHello(t, cfgs["tls13"].cfg)
	two := clientHello(t, cfgs["two-records"].cfg)
	off := bytes.Index(one, []byte("www.example.com")) - recordHeaderLen
	split := resplit(one, off+3)
	bad := bytes.Clone(one)
	bad[9] = 2 // legacy_version major
	var scratch [MaxNameLen]byte
	for name, f := range map[string]func(){
		"one-record":  func() { _, _ = Parse(one) },
		"two-records": func() { _, _ = Parse(two) },
		"prefix":      func() { _, _ = Parse(one[:100]) },
		"not-tls":     func() { _, _ = Parse([]byte("GET / HTTP/1.1")) },
		"split-name":  func() { _, _ = ParseScratch(split, &scratch) },
		"split-noscr": func() { _, _ = Parse(split) },
		"malformed":   func() { _, _ = Parse(bad) },
	} {
		if n := testing.AllocsPerRun(100, f); n != 0 {
			t.Errorf("%s: %v allocs", name, n)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	in := clientHello(b, helloCfgs()["tls13"].cfg)
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(in); err != nil {
			b.Fatal(err)
		}
	}
}
