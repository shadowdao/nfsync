package proxyproto

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// seeds returns the corpus of section 7.3: every table case, every truncation of the valid
// ones, plus the NLB headers.
func seeds() [][]byte {
	var out [][]byte
	for _, c := range append(v1Cases(), v2Cases()...) {
		out = append(out, c.in)
		if c.reason == "" {
			for i := 0; i < len(c.in); i += 7 {
				out = append(out, c.in[:i])
			}
		}
	}
	return append(out, nlbHealthCheck(), nlbData(), AppendV2Local(nil), nil)
}

var fixedReasons = map[Reason]bool{
	ReasonBadSignature: true, ReasonBadV1: true, ReasonBadVersion: true, ReasonBadCommand: true,
	ReasonBadFamily: true, ReasonTooLong: true, ReasonBadTLV: true, ReasonCRCMismatch: true,
}

type result struct {
	h   Header
	n   int
	err error
}

func parse(b []byte) result {
	h, n, err := Parse(b)
	return result{h, n, err}
}

func sameResult(a, b result) bool {
	if a.h != b.h || a.n != b.n {
		return false
	}
	if (a.err == nil) != (b.err == nil) {
		return false
	}
	if a.err == nil {
		return true
	}
	if errors.Is(a.err, ErrNeedMore) || errors.Is(b.err, ErrNeedMore) {
		return errors.Is(a.err, ErrNeedMore) && errors.Is(b.err, ErrNeedMore)
	}
	return a.err.Error() == b.err.Error()
}

// reencode encodes h as v2 with the public encoder.
func reencode(t *testing.T, h Header) []byte {
	t.Helper()
	switch h.Command {
	case CommandLocal:
		return AppendV2Local(nil)
	case CommandProxy:
		b, err := AppendV2(nil, h.Source, h.Destination)
		if err != nil {
			t.Fatalf("AppendV2(%v, %v): %v", h.Source, h.Destination, err)
		}
		return b
	}
	t.Fatalf("bad command %v", h.Command)
	return nil
}

func checkInvariants(t *testing.T, b []byte) {
	r := parse(b)
	switch {
	case r.err == nil:
		if r.n <= 0 || r.n > len(b) {
			t.Fatalf("consumed %d of %d", r.n, len(b))
		}
		if r.h.Version == 1 && r.n > V1MaxLen || r.h.Version == 2 && r.n > MaxV2HeaderLen {
			t.Fatalf("v%d header of %d bytes", r.h.Version, r.n)
		}
		if r.h.Version != 1 && r.h.Version != 2 {
			t.Fatalf("version %d", r.h.Version)
		}
		switch r.h.Command {
		case CommandProxy:
			for _, a := range []netip.AddrPort{r.h.Source, r.h.Destination} {
				if !a.IsValid() || a.Addr().Zone() != "" || a.Addr().Is4In6() {
					t.Fatalf("bad address %v", a)
				}
			}
		case CommandLocal:
			if r.h.Source.IsValid() || r.h.Destination.IsValid() {
				t.Fatalf("LOCAL with addresses: %+v", r.h)
			}
		default:
			t.Fatalf("command %v", r.h.Command)
		}
		if r.h.Version == 1 && (r.h.AWSVPCEndpointID != "" || r.h.CRC32CVerified) {
			t.Fatalf("v1 with TLV data: %+v", r.h)
		}
		// The header depends only on its own bytes.
		if r2 := parse(b[:r.n]); !sameResult(r, r2) {
			t.Fatalf("Parse(b[:n]) = %+v, want %+v", r2, r)
		}
		// Every proper prefix asks for more, never past the header.
		for i := 0; i < r.n; i++ {
			p := parse(b[:i])
			if !errors.Is(p.err, ErrNeedMore) || p.n <= 0 || i+p.n > r.n {
				t.Fatalf("prefix %d of %d-byte header: %+v", i, r.n, p)
			}
		}
		// Round trip through the encoder.
		enc := reencode(t, r.h)
		r3 := parse(enc)
		if r3.err != nil || r3.n != len(enc) || r3.h.Command != r.h.Command ||
			r3.h.Source != r.h.Source || r3.h.Destination != r.h.Destination {
			t.Fatalf("round trip: %+v -> %x -> %+v", r.h, enc, r3)
		}
	case errors.Is(r.err, ErrNeedMore):
		if r.n <= 0 || r.h != (Header{}) {
			t.Fatalf("need-more result %+v", r)
		}
		if len(b) >= MaxV2HeaderLen {
			t.Fatalf("need-more with %d bytes", len(b))
		}
		if len(b) > 0 && b[0] == 'P' {
			if len(b) >= V1MaxLen || r.n != max(1, V1MinLen-len(b)) {
				t.Fatalf("v1 need %d with %d bytes", r.n, len(b))
			}
		} else if len(b) >= V2FixedLen {
			if len(b)+r.n != V2FixedLen+int(binary.BigEndian.Uint16(b[14:16])) {
				t.Fatalf("v2 need %d inconsistent with len field", r.n)
			}
		} else if len(b) > 0 && r.n != V2FixedLen-len(b) {
			t.Fatalf("v2 need %d with %d bytes", r.n, len(b))
		}
		// Fewer bytes than asked for can never complete the header.
		pad := make([]byte, len(b)+r.n-1)
		copy(pad, b)
		for i := len(b); i < len(pad); i++ {
			pad[i] = '\n'
		}
		if parse(pad).err == nil {
			t.Fatalf("completed with fewer than %d more bytes", r.n)
		}
	default:
		var e *Error
		if !errors.As(r.err, &e) || !fixedReasons[e.Reason] || r.n != 0 || r.h != (Header{}) {
			t.Fatalf("error result %+v", r)
		}
	}
	// Prefix consistency: appending bytes never changes a definite result.
	if !errors.Is(r.err, ErrNeedMore) {
		ext := append(append([]byte{}, b...), "\r\nPROXY TCP4 1.1.1.1 1.1.1.1 1 1\r\n"...)
		if r2 := parse(ext); !sameResult(r, r2) {
			t.Fatalf("appending bytes changed %+v to %+v", r, r2)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range seeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) { checkInvariants(t, b) })
}

// FuzzParseChunked feeds data in fuzzer-chosen chunks (TCP segmentation): the first definite
// result must equal the one-shot result, and a need-more at the end must match too.
func FuzzParseChunked(f *testing.F) {
	for i, s := range seeds() {
		f.Add(s, []byte{byte(i), 1, 3, 7, 16, 2})
	}
	f.Fuzz(func(t *testing.T, data, cuts []byte) {
		want := parse(data)
		var got result
		end := 0
		for k := 0; ; k++ {
			step := 1
			if len(cuts) > 0 {
				step = 1 + int(cuts[k%len(cuts)])
			}
			end = min(len(data), end+step)
			got = parse(data[:end])
			if !errors.Is(got.err, ErrNeedMore) || end == len(data) {
				break
			}
		}
		if !sameResult(got, want) {
			t.Fatalf("chunked %+v (at %d bytes), one shot %+v", got, end, want)
		}
	})
}

// FuzzRoundTrip: structured input -> encoder (public, or the test encoder with TLVs) -> Parse
// -> equal.
func FuzzRoundTrip(f *testing.F) {
	f.Add([]byte{192, 0, 2, 1}, []byte{198, 51, 100, 2}, uint16(1), uint16(443), []byte{}, "", false, false)
	f.Add(make([]byte, 16), []byte{32, 1, 13, 184, 15: 1}, uint16(0), uint16(65535), []byte{1, 2, 'h', '2'}, "vpce-0abc", true, false)
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4}, []byte{1, 1, 1, 1}, uint16(9), uint16(9), []byte{0xEA, 0, 0x03, 4, 0}, "", true, false)
	f.Add([]byte{}, []byte{}, uint16(0), uint16(0), []byte{0x20, 5, 1, 2, 3, 4, 5}, "a", true, true)
	f.Fuzz(func(t *testing.T, sraw, draw []byte, sp, dp uint16, tlvSpec []byte, vpce string, withCRC, local bool) {
		toAddr := func(raw []byte) netip.Addr {
			if len(raw) >= 16 {
				return netip.AddrFrom16([16]byte(raw[:16]))
			}
			var a [4]byte
			copy(a[:], raw)
			return netip.AddrFrom4(a)
		}
		src, dst := netip.AddrPortFrom(toAddr(sraw), sp), netip.AddrPortFrom(toAddr(draw), dp)

		// Public encoder.
		b, err := AppendV2(nil, src, dst)
		if err != nil {
			t.Fatal(err)
		}
		want := Header{Version: 2, Command: CommandProxy,
			Source:      netip.AddrPortFrom(src.Addr().Unmap(), sp),
			Destination: netip.AddrPortFrom(dst.Addr().Unmap(), dp)}
		if h, n, err := Parse(b); err != nil || n != len(b) || h != want {
			t.Fatalf("AppendV2 round trip: %+v %d %v, want %+v", h, n, err, want)
		}

		// Test encoder with TLVs. CRC32C and AWS types in the spec are remapped so the
		// generated header is always valid; they are driven by withCRC and vpce.
		var tlvs []tlv
		for p := 0; p+2 <= len(tlvSpec) && len(tlvs) < MaxTLVs-2; {
			typ, l := tlvSpec[p], int(tlvSpec[p+1])
			p += 2
			l = min(l, len(tlvSpec)-p)
			if typ == TypeCRC32C || typ == TypeAWS {
				typ = TypeNOOP
			}
			tlvs = append(tlvs, tlv{typ, tlvSpec[p : p+l]})
			p += l
		}
		wantVPCE := ""
		if validVPCEndpointID([]byte(vpce)) {
			tlvs = append(tlvs, awsVPCE(vpce))
			wantVPCE = vpce
		}
		verCmd, fam := byte(0x21), byte(famTCP4)
		var addr []byte
		switch {
		case local:
			verCmd, fam = 0x20, famUnspec
			want = Header{Version: 2, Command: CommandLocal}
		case want.Source.Addr().Is4() && want.Destination.Addr().Is4():
			addr = b[V2FixedLen:]
		default:
			fam, addr = famTCP6, b[V2FixedLen:]
		}
		want.AWSVPCEndpointID, want.CRC32CVerified = wantVPCE, withCRC
		enc := buildV2(verCmd, fam, addr, tlvs, withCRC, false)
		if len(enc)-V2FixedLen > MaxV2Len {
			if _, _, err := Parse(enc); ReasonOf(err) != ReasonTooLong {
				t.Fatalf("oversized header: %v", err)
			}
			return
		}
		if h, n, err := Parse(enc); err != nil || n != len(enc) || h != want {
			t.Fatalf("TLV round trip: %+v %d %v, want %+v (%x)", h, n, err, want, enc)
		}
		if withCRC {
			enc[len(enc)-1] ^= 0x80
			if _, _, err := Parse(enc); ReasonOf(err) != ReasonCRCMismatch {
				t.Fatalf("corrupted CRC: %v", err)
			}
		}
	})
}
