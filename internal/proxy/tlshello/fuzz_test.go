package tlshello

import (
	"crypto/tls"
	"errors"
	"testing"
)

func fuzzSeeds(tb testing.TB) [][]byte {
	var out [][]byte
	for name, c := range helloCfgs() {
		if name == "too-long" {
			continue
		}
		b := clientHello(tb, c.cfg)
		out = append(out, b, resplit(b, 7), resplit(b, 1, 50), b[:len(b)/2])
	}
	small := clientHello(tb, &tls.Config{ServerName: "s.example", CurvePreferences: []tls.CurveID{tls.X25519}})
	out = append(out, small, resplit(small, 3))
	h := defHello()
	h.exts = sniExt(7, "zz", 0, "a.b")
	out = append(out, h.bytes(), []byte("GET / HTTP/1.1\r\n"), []byte("SSH-2.0-x\r\n"), nil)
	return out
}

func sameResult(sa []byte, ea error, sb []byte, eb error) bool {
	return ea == eb && len(sa) == len(sb) && (sa == nil) == (sb == nil) && (len(sa) == 0 || &sa[0] == &sb[0])
}

func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sni, err := Parse(b)
		if err == nil && sni != nil {
			if subOf(sni, b) < 0 {
				t.Fatal("sni is not a sub-slice of the input")
			}
			if len(sni) > MaxNameLen {
				t.Fatalf("sni of %d bytes", len(sni))
			}
			for _, c := range sni {
				if c < 0x21 || c > 0x7e {
					t.Fatalf("sni byte %#x", c)
				}
			}
		}
		if err != nil && sni != nil {
			t.Fatal("sni with error")
		}
		if err != nil && err != ErrIncomplete {
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("unexpected error type %T", err)
			}
		}
		if len(b) > MaxLen && err == ErrIncomplete {
			t.Fatal("ErrIncomplete past MaxLen")
		}

		// ParseScratch agrees with Parse except for split names.
		var scratch [MaxNameLen]byte
		ssni, serr := ParseScratch(b, &scratch)
		if errors.Is(err, ErrSplitName) {
			if serr != nil || len(ssni) == 0 || &ssni[0] != &scratch[0] {
				t.Fatalf("split: ParseScratch %q, %v", ssni, serr)
			}
		} else if !sameResult(sni, err, ssni, serr) {
			t.Fatalf("Parse %q, %v; ParseScratch %q, %v", sni, err, ssni, serr)
		}

		// Prefix consistency: once a prefix is decided, every longer prefix agrees.
		if len(b) <= 4096 {
			decided := false
			for i := range len(b) {
				ps, pe := Parse(b[:i])
				if pe == ErrIncomplete {
					if decided {
						t.Fatalf("prefix %d incomplete after a decided prefix", i)
					}
					continue
				}
				decided = true
				if !sameResult(ps, pe, sni, err) {
					t.Fatalf("prefix %d: %q, %v; full: %q, %v", i, ps, pe, sni, err)
				}
			}
		}
	})
}
