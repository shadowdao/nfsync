package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"strings"
	"testing"
)

// tlv is a raw TLV for the test encoder.
type tlv struct {
	typ byte
	val []byte
}

// buildV2 is a test-only encoder: arbitrary ver/cmd and family bytes, address block, TLVs, and
// an optional CRC32C TLV (appended last, with a correct checksum unless badCRC).
func buildV2(verCmd, fam byte, addr []byte, tlvs []tlv, withCRC, badCRC bool) []byte {
	b := append([]byte{}, v2Sig[:]...)
	b = append(b, verCmd, fam, 0, 0)
	b = append(b, addr...)
	for _, t := range tlvs {
		b = append(b, t.typ)
		b = binary.BigEndian.AppendUint16(b, uint16(len(t.val)))
		b = append(b, t.val...)
	}
	crcOff := -1
	if withCRC {
		b = append(b, TypeCRC32C, 0, 4)
		crcOff = len(b)
		b = append(b, 0, 0, 0, 0)
	}
	binary.BigEndian.PutUint16(b[14:16], uint16(len(b)-V2FixedLen))
	if crcOff >= 0 {
		c := checksum(b, crcOff)
		if badCRC {
			c ^= 1
		}
		binary.BigEndian.PutUint32(b[crcOff:], c)
	}
	return b
}

func addr4(src, dst string, sp, dp uint16) []byte {
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	b := append(s[:], d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func addr6(src, dst string, sp, dp uint16) []byte {
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	b := append(s[:], d[:]...)
	b = binary.BigEndian.AppendUint16(b, sp)
	return binary.BigEndian.AppendUint16(b, dp)
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func awsVPCE(id string) tlv { return tlv{TypeAWS, append([]byte{AWSSubtypeVPCEndpointID}, id...)} }

// nlbHealthCheck reconstructs the 23-byte header AWS NLB health checks send (docs/aws-nlb-proxy.md,
// "Health checks"): v2 LOCAL, family UNSPEC, len 7 = one CRC32C TLV. The doc records only the
// size and the command, not the bytes; 16 + 7 only fits LOCAL/UNSPEC with one 4-byte TLV.
func nlbHealthCheck() []byte { return buildV2(0x20, 0x00, nil, nil, true, false) }

// nlbData is an NLB-style data header: TCP4, CRC32C, NOOP padding, VPC endpoint ID.
func nlbData() []byte {
	return buildV2(0x21, 0x11, addr4("203.0.113.7", "10.20.1.5", 51234, 443),
		[]tlv{{TypeNOOP, make([]byte, 6)}, awsVPCE("vpce-0123456789abcdef0")}, true, false)
}

// v1Long builds a grammatical TCP6 line of exactly n bytes (n in 104..110).
func v1Long(n int) string {
	src := "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255" // 45
	dst := "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"       // 39
	base := "PROXY TCP6 " + src + " " + dst + " "          // 97
	ports := map[int]string{104: "1 12", 105: "12 12", 106: "123 12", 107: "1234 567",
		108: "1234 5678", 109: "12345 5678", 110: "12345 12345"}[n]
	return base + ports + "\r\n"
}

type parseCase struct {
	name   string
	in     []byte
	want   Header
	wantN  int    // 0 means len(in) on success
	reason Reason // "" means success
}

func v1Cases() []parseCase {
	ok := func(name, line string, h Header) parseCase { return parseCase{name: name, in: []byte(line), want: h} }
	bad := func(name, line string, r Reason) parseCase { return parseCase{name: name, in: []byte(line), reason: r} }
	tcp4 := Header{Version: 1, Command: CommandProxy, Source: ap("192.0.2.1:56324"), Destination: ap("198.51.100.2:443")}
	return []parseCase{
		ok("tcp4", "PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n", tcp4),
		ok("tcp6", "PROXY TCP6 2001:db8::1 2001:db8::2 1 65535\r\n",
			Header{Version: 1, Command: CommandProxy, Source: ap("[2001:db8::1]:1"), Destination: ap("[2001:db8::2]:65535")}),
		ok("tcp6 mapped source unmapped", "PROXY TCP6 ::ffff:192.0.2.1 ::FFFF:198.51.100.2 0 0\r\n",
			Header{Version: 1, Command: CommandProxy, Source: ap("192.0.2.1:0"), Destination: ap("198.51.100.2:0")}),
		ok("unknown", "PROXY UNKNOWN\r\n", Header{Version: 1, Command: CommandLocal}),
		ok("107 bytes", v1Long(107), Header{Version: 1, Command: CommandProxy,
			Source: ap("[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:1234"), Destination: ap("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:567")}),
		{name: "payload after CRLF not consumed", in: []byte("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\nGET / HTTP/1.0\r\n"),
			want: tcp4, wantN: len("PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n")},

		bad("108 bytes", v1Long(108), ReasonTooLong),
		bad("110 bytes", v1Long(110), ReasonTooLong),
		bad("port leading zero", "PROXY TCP4 192.0.2.1 198.51.100.2 080 443\r\n", ReasonBadV1),
		bad("port leading zero dst", "PROXY TCP4 192.0.2.1 198.51.100.2 80 00\r\n", ReasonBadV1),
		bad("addr leading zero", "PROXY TCP4 192.0.2.01 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("double space after PROXY", "PROXY  TCP4 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("double space after proto", "PROXY TCP4  192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("double space between addrs", "PROXY TCP4 192.0.2.1  198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("double space between ports", "PROXY TCP4 192.0.2.1 198.51.100.2 80  443\r\n", ReasonBadV1),
		bad("trailing space", "PROXY TCP4 192.0.2.1 198.51.100.2 80 443 \r\n", ReasonBadV1),
		bad("tab separator", "PROXY TCP4\t192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("missing CR", "PROXY TCP4 192.0.2.1 198.51.100.2 80 443\n", ReasonBadV1),
		bad("CR without LF", "PROXY TCP4 192.0.2.1 198.51.100.2 80 443\rX", ReasonBadV1),
		bad("CR CR LF", "PROXY TCP4 192.0.2.1 198.51.100.2 80 443\r\r\n", ReasonBadV1),
		bad("LF inside", "PROXY TCP4 192.0.2.1\n198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("ipv6 zone", "PROXY TCP6 fe80::1%eth0 2001:db8::2 80 443\r\n", ReasonBadV1),
		bad("ipv4 in TCP6", "PROXY TCP6 192.0.2.1 2001:db8::2 80 443\r\n", ReasonBadV1),
		bad("ipv4 dst in TCP6", "PROXY TCP6 2001:db8::1 192.0.2.1 80 443\r\n", ReasonBadV1),
		bad("ipv6 in TCP4", "PROXY TCP4 2001:db8::1 192.0.2.1 80 443\r\n", ReasonBadV1),
		bad("mapped in TCP4", "PROXY TCP4 ::ffff:192.0.2.1 192.0.2.1 80 443\r\n", ReasonBadV1),
		bad("port 65536", "PROXY TCP4 192.0.2.1 198.51.100.2 65536 443\r\n", ReasonBadV1),
		bad("port 6 digits", "PROXY TCP4 192.0.2.1 198.51.100.2 100000 443\r\n", ReasonBadV1),
		bad("port plus sign", "PROXY TCP4 192.0.2.1 198.51.100.2 +80 443\r\n", ReasonBadV1),
		bad("port minus sign", "PROXY TCP4 192.0.2.1 198.51.100.2 80 -1\r\n", ReasonBadV1),
		bad("port hex", "PROXY TCP4 192.0.2.1 198.51.100.2 0x50 443\r\n", ReasonBadV1),
		bad("missing port", "PROXY TCP4 192.0.2.1 198.51.100.2 80\r\n", ReasonBadV1),
		bad("empty port", "PROXY TCP4 192.0.2.1 198.51.100.2  443\r\n", ReasonBadV1),
		bad("extra field", "PROXY TCP4 192.0.2.1 198.51.100.2 80 443 1\r\n", ReasonBadV1),
		bad("short ipv4", "PROXY TCP4 192.0.2 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("octet 256", "PROXY TCP4 192.0.2.256 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("lowercase proto", "PROXY tcp4 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("unknown proto", "PROXY UDP4 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("proto too long", "PROXY UNKNOWNX\r\n", ReasonBadV1),
		bad("unknown with addresses", "PROXY UNKNOWN 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("unknown with space", "PROXY UNKNOWN \r\n", ReasonBadV1),
		bad("TCP4 then CRLF", "PROXY TCP4\r\n", ReasonBadV1),
		bad("NUL in line", "PROXY TCP4 192.0.2.1\x00198.51.100.2 80 443\r\n", ReasonBadV1),
		bad("address too long", "PROXY TCP4 1111111111111111 1.1.1.1 1 1\r\n", ReasonBadV1),
		bad("lowercase PROXY", "proxy TCP4 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadSignature),
		bad("PROXY without space", "PROXYTCP4 192.0.2.1 198.51.100.2 80 443\r\n", ReasonBadSignature),
		bad("HTTP", "GET / HTTP/1.1\r\n", ReasonBadSignature),
		bad("POST", "POST / HTTP/1.1\r\n", ReasonBadSignature),
		bad("TCP6 address of 46 chars", "PROXY TCP6 "+strings.Repeat("1:", 23), ReasonBadV1),
		bad("107 digits no CRLF", "PROXY TCP4 1.1.1.1 1.1.1.1 1 1"+strings.Repeat("1", 76), ReasonBadV1),
	}
}

func v2Cases() []parseCase {
	ok := func(name string, b []byte, h Header) parseCase { return parseCase{name: name, in: b, want: h} }
	bad := func(name string, b []byte, r Reason) parseCase { return parseCase{name: name, in: b, reason: r} }
	a4 := addr4("192.0.2.1", "198.51.100.2", 56324, 443)
	a6 := addr6("2001:db8::1", "2001:db8::2", 1, 2)
	h4 := Header{Version: 2, Command: CommandProxy, Source: ap("192.0.2.1:56324"), Destination: ap("198.51.100.2:443")}
	h6 := Header{Version: 2, Command: CommandProxy, Source: ap("[2001:db8::1]:1"), Destination: ap("[2001:db8::2]:2")}
	local := Header{Version: 2, Command: CommandLocal}
	with := func(h Header, f func(*Header)) Header { f(&h); return h }
	setLen := func(b []byte, l int) []byte {
		b = append([]byte{}, b...)
		binary.BigEndian.PutUint16(b[14:16], uint16(l))
		return b
	}
	pad := func(n int) []byte { return make([]byte, n) }
	many := func(n int) []tlv {
		t := make([]tlv, n)
		for i := range t {
			t[i] = tlv{TypeNOOP, nil}
		}
		return t
	}
	maxLen := buildV2(0x21, 0x11, a4, []tlv{{TypeNOOP, pad(MaxV2Len - addrLenV4 - 3)}}, false, false)
	overMax := buildV2(0x21, 0x11, a4, []tlv{{TypeNOOP, pad(MaxV2Len - addrLenV4 - 2)}}, false, false)
	overrun := buildV2(0x21, 0x11, a4, []tlv{{TypeNOOP, pad(4)}}, false, false)
	binary.BigEndian.PutUint16(overrun[V2FixedLen+addrLenV4+1:], 5)
	vpceBadChar := buildV2(0x21, 0x11, a4, []tlv{awsVPCE("vpce 1")}, false, false)

	return []parseCase{
		ok("proxy tcp4", buildV2(0x21, 0x11, a4, nil, false, false), h4),
		ok("proxy tcp6", buildV2(0x21, 0x21, a6, nil, false, false), h6),
		ok("proxy tcp6 mapped source", buildV2(0x21, 0x21, addr6("::ffff:192.0.2.1", "2001:db8::2", 1, 2), nil, false, false),
			with(h6, func(h *Header) { h.Source = ap("192.0.2.1:1") })),
		ok("local", buildV2(0x20, 0x00, nil, nil, false, false), local),
		ok("local with TLVs", buildV2(0x20, 0x00, nil, []tlv{{0x01, []byte("h2")}, {TypeNOOP, nil}}, false, false), local),
		ok("proxy with TLVs", buildV2(0x21, 0x11, a4, []tlv{{0x02, []byte("example.com")}, {0x20, pad(5)}, {0xE0, nil}}, false, false), h4),
		ok("crc valid", buildV2(0x21, 0x21, a6, []tlv{{TypeNOOP, pad(3)}}, true, false),
			with(h6, func(h *Header) { h.CRC32CVerified = true })),
		ok("crc valid local", buildV2(0x20, 0x00, nil, nil, true, false), with(local, func(h *Header) { h.CRC32CVerified = true })),
		ok("aws vpce", buildV2(0x21, 0x11, a4, []tlv{awsVPCE("vpce-0abc")}, false, false),
			with(h4, func(h *Header) { h.AWSVPCEndpointID = "vpce-0abc" })),
		ok("aws other subtype ignored", buildV2(0x21, 0x11, a4, []tlv{{TypeAWS, []byte{0x02, ' ', 0}}}, false, false), h4),
		ok("nlb health check (23 bytes)", nlbHealthCheck(), with(local, func(h *Header) { h.CRC32CVerified = true })),
		ok("nlb health check NOOP variant", buildV2(0x20, 0x00, nil, []tlv{{TypeNOOP, pad(4)}}, false, false), local),
		ok("nlb data with vpce", nlbData(), Header{Version: 2, Command: CommandProxy, Source: ap("203.0.113.7:51234"),
			Destination: ap("10.20.1.5:443"), AWSVPCEndpointID: "vpce-0123456789abcdef0", CRC32CVerified: true}),
		ok("len = address size", setLen(buildV2(0x21, 0x11, a4, nil, false, false), addrLenV4), h4),
		ok("len = max", maxLen, h4),
		ok("32 TLVs", buildV2(0x21, 0x11, a4, many(32), false, false), h4),
		ok("31 TLVs + CRC", buildV2(0x21, 0x11, a4, many(31), true, false), with(h4, func(h *Header) { h.CRC32CVerified = true })),
		{name: "bytes after header not consumed", in: append(buildV2(0x21, 0x11, a4, nil, false, false), "payload"...),
			want: h4, wantN: V2FixedLen + addrLenV4},

		bad("bad signature byte", append([]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 'Q', 'U', 'I', 'X'}, pad(20)...), ReasonBadSignature),
		bad("version 1", buildV2(0x11, 0x11, a4, nil, false, false), ReasonBadVersion),
		bad("version 3", buildV2(0x31, 0x11, a4, nil, false, false), ReasonBadVersion),
		bad("command 2", buildV2(0x22, 0x11, a4, nil, false, false), ReasonBadCommand),
		bad("command 0xF", buildV2(0x2F, 0x11, a4, nil, false, false), ReasonBadCommand),
		bad("udp4", buildV2(0x21, 0x12, a4, nil, false, false), ReasonBadFamily),
		bad("udp6", buildV2(0x21, 0x22, a6, nil, false, false), ReasonBadFamily),
		bad("unix stream", buildV2(0x21, 0x31, pad(216), nil, false, false), ReasonBadFamily),
		bad("unix dgram", buildV2(0x21, 0x32, pad(216), nil, false, false), ReasonBadFamily),
		bad("proxy unspec", buildV2(0x21, 0x00, nil, nil, false, false), ReasonBadFamily),
		bad("local tcp4", buildV2(0x20, 0x11, a4, nil, false, false), ReasonBadFamily),
		bad("local tcp6", buildV2(0x20, 0x21, a6, nil, false, false), ReasonBadFamily),
		bad("unspec transport 0x10", buildV2(0x21, 0x10, a4, nil, false, false), ReasonBadFamily),
		bad("len 0 tcp4", setLen(buildV2(0x21, 0x11, nil, nil, false, false), 0), ReasonBadFamily),
		bad("len address-1 tcp4", setLen(buildV2(0x21, 0x11, a4[:11], nil, false, false), addrLenV4-1), ReasonBadFamily),
		bad("len address-1 tcp6", setLen(buildV2(0x21, 0x21, a6[:35], nil, false, false), addrLenV6-1), ReasonBadFamily),
		bad("len max+1", overMax, ReasonTooLong),
		bad("len 0xFFFF (fixed part only)", setLen(buildV2(0x21, 0x11, nil, nil, false, false), 0xFFFF), ReasonTooLong),
		bad("TLV overruns", overrun, ReasonBadTLV),
		bad("TLV header truncated 1", setLen(append(buildV2(0x21, 0x11, a4, nil, false, false), TypeNOOP), addrLenV4+1), ReasonBadTLV),
		bad("TLV header truncated 2", setLen(append(buildV2(0x21, 0x11, a4, nil, false, false), TypeNOOP, 0), addrLenV4+2), ReasonBadTLV),
		bad("TLV length beyond len (overlap)", setLen(buildV2(0x21, 0x11, a4, []tlv{{TypeNOOP, pad(10)}}, false, false), addrLenV4+8), ReasonBadTLV),
		bad("33 TLVs", buildV2(0x21, 0x11, a4, many(33), false, false), ReasonTooLong),
		bad("32 TLVs + CRC", buildV2(0x21, 0x11, a4, many(32), true, false), ReasonTooLong),
		bad("crc invalid", buildV2(0x21, 0x11, a4, nil, true, true), ReasonCRCMismatch),
		bad("crc invalid local", buildV2(0x20, 0x00, nil, nil, true, true), ReasonCRCMismatch),
		bad("crc length 3", buildV2(0x21, 0x11, a4, []tlv{{TypeCRC32C, pad(3)}}, false, false), ReasonBadTLV),
		bad("crc length 5", buildV2(0x21, 0x11, a4, []tlv{{TypeCRC32C, pad(5)}}, false, false), ReasonBadTLV),
		bad("crc duplicate", buildV2(0x21, 0x11, a4, []tlv{{TypeCRC32C, pad(4)}}, true, false), ReasonBadTLV),
		bad("aws empty", buildV2(0x21, 0x11, a4, []tlv{{TypeAWS, nil}}, false, false), ReasonBadTLV),
		bad("aws vpce empty", buildV2(0x21, 0x11, a4, []tlv{awsVPCE("")}, false, false), ReasonBadTLV),
		bad("aws vpce space", vpceBadChar, ReasonBadTLV),
		bad("aws vpce control char", buildV2(0x21, 0x11, a4, []tlv{awsVPCE("vpce-\n")}, false, false), ReasonBadTLV),
		bad("aws vpce too long", buildV2(0x21, 0x11, a4, []tlv{awsVPCE(strings.Repeat("a", 65))}, false, false), ReasonBadTLV),
		bad("aws vpce duplicate", buildV2(0x21, 0x11, a4, []tlv{awsVPCE("a"), awsVPCE("a")}, false, false), ReasonBadTLV),
	}
}

func checkCase(t *testing.T, c parseCase) {
	t.Helper()
	h, n, err := Parse(c.in)
	if c.reason == "" {
		wantN := c.wantN
		if wantN == 0 {
			wantN = len(c.in)
		}
		if err != nil || n != wantN || h != c.want {
			t.Fatalf("Parse = %+v, %d, %v; want %+v, %d, nil", h, n, err, c.want, wantN)
		}
		return
	}
	if err == nil || errors.Is(err, ErrNeedMore) {
		t.Fatalf("Parse = %+v, %d, %v; want reason %s", h, n, err, c.reason)
	}
	if got := ReasonOf(err); got != c.reason {
		t.Fatalf("reason = %q (%v); want %q", got, err, c.reason)
	}
	if n != 0 || h != (Header{}) {
		t.Fatalf("error result carries data: %+v, %d", h, n)
	}
	if !errors.Is(err, &Error{Reason: c.reason}) {
		t.Fatalf("errors.Is does not match reason sentinel")
	}
}

func TestParseV1(t *testing.T) {
	if len(v1Long(107)) != 107 || len(v1Long(108)) != 108 {
		t.Fatal("v1Long lengths")
	}
	for _, c := range v1Cases() {
		t.Run(c.name, func(t *testing.T) { checkCase(t, c) })
	}
}

func TestParseV2(t *testing.T) {
	if len(nlbHealthCheck()) != 23 {
		t.Fatalf("NLB health check header is %d bytes, want 23", len(nlbHealthCheck()))
	}
	for _, c := range v2Cases() {
		t.Run(c.name, func(t *testing.T) { checkCase(t, c) })
	}
}

// TestTruncation: every proper prefix of a valid header is need-more (never an error, never
// success), with a need that does not reach past the header; for v2 the need is exact.
func TestTruncation(t *testing.T) {
	for _, c := range append(v1Cases(), v2Cases()...) {
		if c.reason != "" {
			continue
		}
		_, full, _ := Parse(c.in)
		for i := 0; i < full; i++ {
			_, need, err := Parse(c.in[:i])
			if !errors.Is(err, ErrNeedMore) {
				t.Fatalf("%s: prefix %d: err = %v, want need-more", c.name, i, err)
			}
			if need <= 0 || i+need > full {
				t.Fatalf("%s: prefix %d: need %d, header is %d bytes", c.name, i, need, full)
			}
			if c.in[0] != 'P' && i > 0 {
				want := V2FixedLen - i
				if i >= V2FixedLen {
					want = full - i
				}
				if need != want {
					t.Fatalf("%s: prefix %d: need %d, want exactly %d", c.name, i, need, want)
				}
			}
		}
	}
}

// TestTruncatedInvalid: for headers whose fixed part is bad, rejection happens as soon as the
// offending byte arrives, and every earlier prefix is need-more.
func TestEarlyReject(t *testing.T) {
	for _, tc := range []struct {
		in []byte
		at int
	}{
		{buildV2(0x11, 0x11, addr4("1.1.1.1", "1.1.1.1", 1, 1), nil, false, false), 13},
		{buildV2(0x22, 0x11, addr4("1.1.1.1", "1.1.1.1", 1, 1), nil, false, false), 13},
		{buildV2(0x21, 0x12, addr4("1.1.1.1", "1.1.1.1", 1, 1), nil, false, false), 14},
		{[]byte("PROXY TCP4 1.1.1.1  "), 20},
		{[]byte("PROXY TCP9 "), 11},
		{[]byte("PROXX"), 5},
	} {
		for i := 0; i < tc.at; i++ {
			if _, _, err := Parse(tc.in[:i]); !errors.Is(err, ErrNeedMore) {
				t.Fatalf("%q prefix %d: %v", tc.in, i, err)
			}
		}
		if _, _, err := Parse(tc.in[:tc.at]); err == nil || errors.Is(err, ErrNeedMore) {
			t.Fatalf("%q: not rejected at %d: %v", tc.in, tc.at, err)
		}
	}
}

// TestExactReader simulates a caller that reads exactly the requested number of bytes from a
// stream holding a header followed by payload: it must never read past the header.
func TestExactReader(t *testing.T) {
	for _, c := range append(v1Cases(), v2Cases()...) {
		if c.reason != "" {
			continue
		}
		stream := append(append([]byte{}, c.in...), "PAYLOAD-PAYLOAD-PAYLOAD"...)
		_, hlen, _ := Parse(c.in)
		var buf []byte
		for {
			h, n, err := Parse(buf)
			if errors.Is(err, ErrNeedMore) {
				if len(buf)+n > hlen {
					t.Fatalf("%s: asked for %d bytes at %d, header is %d", c.name, n, len(buf), hlen)
				}
				buf = stream[:len(buf)+n]
				continue
			}
			if err != nil || n != hlen || h != c.want || len(buf) != hlen {
				t.Fatalf("%s: %+v %d %v (read %d)", c.name, h, n, err, len(buf))
			}
			break
		}
	}
}

func TestDetect(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Signature
	}{
		{"", SignatureNeedMore},
		{"P", SignatureNeedMore},
		{"PROXY", SignatureNeedMore},
		{"PROXY ", SignatureV1},
		{"PROXY UNKNOWN\r\n", SignatureV1},
		{"PROXYX", SignatureNone},
		{"PO", SignatureNone},
		{"GET /healthz HTTP/1.1\r\n", SignatureNone},
		{"HEAD / HTTP/1.1\r\n", SignatureNone},
		{"\r", SignatureNeedMore},
		{"\r\n\r\n", SignatureNeedMore},
		{"\r\n\r\n\r\n", SignatureNone},
		{string(v2Sig[:11]), SignatureNeedMore},
		{string(v2Sig[:]), SignatureV2},
		{string(nlbHealthCheck()), SignatureV2},
		{"\x16\x03\x01", SignatureNone},
	} {
		if got := Detect([]byte(tc.in)); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestAppendV2(t *testing.T) {
	for _, tc := range []struct {
		src, dst string
		fam      byte
		size     int
		wantSrc  string
		wantDst  string
	}{
		{"192.0.2.1:1", "198.51.100.2:2", famTCP4, 28, "192.0.2.1:1", "198.51.100.2:2"},
		{"[2001:db8::1]:1", "[2001:db8::2]:2", famTCP6, 52, "[2001:db8::1]:1", "[2001:db8::2]:2"},
		{"192.0.2.1:1", "[2001:db8::2]:2", famTCP6, 52, "192.0.2.1:1", "[2001:db8::2]:2"},
		{"[2001:db8::1]:1", "198.51.100.2:2", famTCP6, 52, "[2001:db8::1]:1", "198.51.100.2:2"},
		{"[::ffff:192.0.2.1]:1", "[::ffff:198.51.100.2]:2", famTCP4, 28, "192.0.2.1:1", "198.51.100.2:2"},
		{"[fe80::1%eth0]:1", "[fe80::2]:2", famTCP6, 52, "[fe80::1]:1", "[fe80::2]:2"},
	} {
		b, err := AppendV2([]byte("x"), ap(tc.src), ap(tc.dst))
		if err != nil || len(b) != 1+tc.size || b[0] != 'x' || b[1+13] != tc.fam || b[1+12] != 0x21 {
			t.Fatalf("%s %s: %x %v", tc.src, tc.dst, b, err)
		}
		h, n, err := Parse(b[1:])
		want := Header{Version: 2, Command: CommandProxy, Source: ap(tc.wantSrc), Destination: ap(tc.wantDst)}
		if err != nil || n != tc.size || h != want {
			t.Fatalf("%s %s: round trip %+v %d %v", tc.src, tc.dst, h, n, err)
		}
	}
	if tc := (netip.AddrPort{}); true {
		if b, err := AppendV2(nil, tc, ap("1.1.1.1:1")); !errors.Is(err, ErrInvalidAddr) || b != nil {
			t.Fatalf("invalid src: %x %v", b, err)
		}
		if _, err := AppendV2(nil, ap("1.1.1.1:1"), tc); !errors.Is(err, ErrInvalidAddr) {
			t.Fatalf("invalid dst: %v", err)
		}
	}
	// Mixed families: the IPv4 side is v4-mapped.
	b, _ := AppendV2(nil, ap("192.0.2.1:1"), ap("[2001:db8::2]:2"))
	if !bytes.Equal(b[16:32], netip.MustParseAddr("::ffff:192.0.2.1").AsSlice()) {
		t.Fatalf("source not v4-mapped: %x", b[16:32])
	}
}

func TestAppendV2Local(t *testing.T) {
	b := AppendV2Local(nil)
	want := append(append([]byte{}, v2Sig[:]...), 0x20, 0x00, 0x00, 0x00)
	if !bytes.Equal(b, want) {
		t.Fatalf("%x", b)
	}
	h, n, err := Parse(b)
	if err != nil || n != 16 || h != (Header{Version: 2, Command: CommandLocal}) {
		t.Fatalf("%+v %d %v", h, n, err)
	}
}

func TestCRC32CKnownVector(t *testing.T) {
	// CRC32C("123456789") = 0xE3069283 (RFC 3720 check value): guards against the wrong table.
	if got := crc32.Checksum([]byte("123456789"), castagnoli); got != 0xE3069283 {
		t.Fatalf("castagnoli table: %08x", got)
	}
	// checksum treats the 4-byte window as zero regardless of its content.
	a := []byte("abcd\xff\xff\xff\xffefgh")
	b := []byte("abcd\x00\x00\x00\x00efgh")
	if checksum(a, 4) != checksum(b, 4) || checksum(b, 4) != crc32.Checksum(b, castagnoli) {
		t.Fatal("CRC field not zeroed")
	}
}

func TestReasonOf(t *testing.T) {
	if ReasonOf(nil) != "" || ReasonOf(ErrNeedMore) != "" || ReasonOf(errors.New("x")) != "" {
		t.Fatal("ReasonOf on non-*Error")
	}
	_, _, err := Parse([]byte("GET"))
	if ReasonOf(err) != ReasonBadSignature || !errors.Is(err, ErrBadSignature) || errors.Is(err, ErrBadV1) {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "GET") {
		t.Fatal("error echoes input")
	}
}
