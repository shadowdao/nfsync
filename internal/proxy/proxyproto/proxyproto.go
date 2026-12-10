// Package proxyproto parses PROXY protocol v1 and v2 headers and encodes v2 headers.
//
// It implements section 2.2 (parsing), 2.3 (encoding), 2.9 (optional-header detection) and
// 7.2 (input limits) of docs/design/builtin-proxy.md. The package does no I/O: callers hand it
// bytes and get back a header, "need N more bytes" or an error with a fixed reason. Parsing is
// prefix-consistent: once Parse returns a header or an error for some bytes, appending more bytes
// never changes that result, so a caller may feed TCP segments as they arrive.
//
// # Reading strategy
//
// For v2, Parse asks for exactly the 16-byte fixed part, then exactly the remaining `len` bytes;
// it never asks for a byte beyond the header. For v1 it asks for at least 15 bytes (the shortest
// valid line), then one byte at a time; a caller that reads exactly the requested number of
// bytes therefore never reads past the header either. Callers that read v1 in one 107-byte read
// (as the design note describes) keep the bytes after n as client payload.
//
// # Strictness choices beyond the design note
//
// The PROXY specification lets receivers be lenient in several places. This package always
// takes the strict option, and these choices are part of its contract:
//
//   - Detection is decided byte by byte: anything that stops being a prefix of "PROXY " or of
//     the 12-byte v2 signature is bad_signature at once (so "PROXX" is bad_signature, not
//     bad_v1).
//   - v1 UNKNOWN is accepted only as the exact line "PROXY UNKNOWN\r\n". The specification lets
//     a sender put arbitrary text between UNKNOWN and CRLF; that is rejected as bad_v1.
//   - v1 TCP4 addresses must parse as IPv4 dotted quads (no leading zeros, as netip.ParseAddr
//     enforces). v1 TCP6 addresses must parse as IPv6 (an IPv4 literal is rejected; the
//     v4-mapped form ::ffff:a.b.c.d is IPv6 text and accepted, then unmapped). Zones are
//     rejected. Tokens are checked character by character (TCP4: digits and '.', at most 15;
//     TCP6: hex digits, ':' and '.', at most 45; ports: digits, at most 5), so junk is
//     rejected as soon as it arrives rather than at the 107-byte limit.
//   - A v1 line still incomplete after 107 bytes is too_long, even when every byte so far was
//     grammatical (long IPv6 forms such as "ffff:…:255.255.255.255" can exceed the limit).
//   - v2 LOCAL must use family UNSPEC (0x00), and PROXY must use TCP over IPv4 (0x11) or TCP
//     over IPv6 (0x21). The specification says a receiver should accept LOCAL with any family
//     and ignore the addresses; here LOCAL with 0x11/0x21, and PROXY with UNSPEC, are
//     bad_family.
//   - A v2 `len` smaller than the family's address block (12 or 36) is reported as bad_family
//     (the address block does not fit the family). A `len` above MaxV2Len is too_long; both are
//     decided from the 16-byte fixed part, before the rest is requested.
//   - The version nibble is checked first (bad_version), then the command (bad_command), then
//     the family (bad_family), each as soon as its byte is available.
//   - The TLV area must be exactly covered by TLVs: one or two trailing bytes that cannot hold a
//     TLV header are bad_tlv, as is a TLV whose length runs past `len`.
//   - More than MaxTLVs TLVs (NOOP and unknown types included) is too_long.
//   - PP2_TYPE_CRC32C must have a 4-byte value and may appear once; otherwise bad_tlv. The
//     checksum is big-endian, computed over the whole header with the value zeroed.
//   - PP2_TYPE_AWS must have at least the subtype byte. Subtype 0x01 (VPC endpoint ID) may appear
//     once and must be 1 to 64 bytes of printable, non-space ASCII; otherwise bad_tlv. Other AWS
//     subtypes are ignored.
//   - Other TLV types (ALPN, authority, SSL, …) are walked for well-formedness only; their
//     contents are not validated.
//   - Both Source and Destination are normalised with Unmap(), not only the source, so that a
//     header re-encoded with AppendV2 parses to the same Header.
//
// Error details are fixed strings that never contain input bytes, so they are safe to log.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
)

// Limits (design note section 7.2).
const (
	// V1MaxLen is the longest accepted v1 line, CRLF included.
	V1MaxLen = 107
	// V1MinLen is the shortest valid v1 line ("PROXY UNKNOWN\r\n").
	V1MinLen = 15
	// V2FixedLen is the size of the v2 signature, version/command, family and length fields.
	V2FixedLen = 16
	// MaxV2Len is the largest accepted v2 `len` field (bytes after the fixed part).
	MaxV2Len = 2048
	// MaxTLVs is the largest number of TLVs accepted in a v2 header.
	MaxTLVs = 32
	// MaxV2HeaderLen is the longest v2 header Parse accepts.
	MaxV2HeaderLen = V2FixedLen + MaxV2Len
)

// v2 TLV types and subtypes this package knows.
const (
	TypeCRC32C              = 0x03
	TypeNOOP                = 0x04
	TypeAWS                 = 0xEA
	AWSSubtypeVPCEndpointID = 0x01

	maxVPCEndpointIDLen = 64
)

const (
	famUnspec  = 0x00
	famTCP4    = 0x11
	famTCP6    = 0x21
	addrLenV4  = 12
	addrLenV6  = 36
	verCmdBase = 0x20
)

var v2Sig = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const v1Prefix = "PROXY "

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Command is the PROXY command of a header.
type Command uint8

const (
	// CommandLocal: the connection was made by the proxy itself (v2 LOCAL, v1 UNKNOWN);
	// the addresses are absent and the TCP peer is the client.
	CommandLocal Command = iota + 1
	// CommandProxy: the connection is relayed for the client in Source.
	CommandProxy
)

func (c Command) String() string {
	switch c {
	case CommandLocal:
		return "local"
	case CommandProxy:
		return "proxy"
	}
	return "invalid"
}

// Header is a parsed PROXY header.
type Header struct {
	// Version is 1 or 2.
	Version int
	// Command is CommandProxy or CommandLocal (v1 UNKNOWN maps to CommandLocal).
	Command Command
	// Source and Destination are set only for CommandProxy. Both are Unmap()-ed and have no
	// zone.
	Source      netip.AddrPort
	Destination netip.AddrPort
	// AWSVPCEndpointID is the PP2_TYPE_AWS subtype 0x01 value, if present (v2 only).
	AWSVPCEndpointID string
	// CRC32CVerified is true when a PP2_TYPE_CRC32C TLV was present and matched (v2 only).
	CRC32CVerified bool
}

// Reason is one of the fixed rejection reasons of section 2.2.
type Reason string

const (
	ReasonTimeout      Reason = "timeout" // caller-side: header deadline expired
	ReasonEOF          Reason = "eof"     // caller-side: connection closed before the header ended
	ReasonBadSignature Reason = "bad_signature"
	ReasonBadV1        Reason = "bad_v1"
	ReasonBadVersion   Reason = "bad_version"
	ReasonBadCommand   Reason = "bad_command"
	ReasonBadFamily    Reason = "bad_family"
	ReasonTooLong      Reason = "too_long"
	ReasonBadTLV       Reason = "bad_tlv"
	ReasonCRCMismatch  Reason = "crc_mismatch"
)

// Error is a header rejection. Detail is a fixed string that never contains input bytes.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "proxyproto: " + string(e.Reason)
	}
	return "proxyproto: " + string(e.Reason) + ": " + e.Detail
}

// Is makes errors.Is(err, ErrBadV1) (and the other sentinels) match any Error with that reason.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Detail == "" && t.Reason == e.Reason
}

// Sentinels for errors.Is. Parse never returns these values themselves.
var (
	ErrBadSignature = &Error{Reason: ReasonBadSignature}
	ErrBadV1        = &Error{Reason: ReasonBadV1}
	ErrBadVersion   = &Error{Reason: ReasonBadVersion}
	ErrBadCommand   = &Error{Reason: ReasonBadCommand}
	ErrBadFamily    = &Error{Reason: ReasonBadFamily}
	ErrTooLong      = &Error{Reason: ReasonTooLong}
	ErrBadTLV       = &Error{Reason: ReasonBadTLV}
	ErrCRCMismatch  = &Error{Reason: ReasonCRCMismatch}
)

// ErrNeedMore is returned by Parse when b is a valid but incomplete header prefix. The int
// result is then the minimum number of additional bytes needed (always > 0).
var ErrNeedMore = errors.New("proxyproto: need more bytes")

// ErrInvalidAddr is returned by AppendV2 for an invalid address.
var ErrInvalidAddr = errors.New("proxyproto: invalid address")

// ReasonOf returns the rejection reason of err, or "" if err is not an *Error.
func ReasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func reject(r Reason, detail string) error { return &Error{Reason: r, Detail: detail} }

// Signature is the result of Detect.
type Signature int

const (
	// SignatureNeedMore: the bytes so far are a prefix of a PROXY signature; read more
	// (at least one byte) and call Detect again.
	SignatureNeedMore Signature = iota
	// SignatureNone: the bytes are not a PROXY header.
	SignatureNone
	// SignatureV1: the bytes start with "PROXY ".
	SignatureV1
	// SignatureV2: the bytes start with the 12-byte v2 signature.
	SignatureV2
)

func (s Signature) String() string {
	switch s {
	case SignatureNeedMore:
		return "need_more"
	case SignatureNone:
		return "none"
	case SignatureV1:
		return "v1"
	case SignatureV2:
		return "v2"
	}
	return "invalid"
}

// Detect reports whether b starts with a PROXY v1 or v2 signature. It is meant for ports where
// the header is optional (the health endpoint, section 2.9): on SignatureNone the bytes are
// handed on unchanged; on SignatureV1/V2 the caller uses Parse. Empty input is SignatureNeedMore.
func Detect(b []byte) Signature {
	if isPrefix(b, v1Prefix) {
		if len(b) >= len(v1Prefix) {
			return SignatureV1
		}
		return SignatureNeedMore
	}
	if isPrefix(b, string(v2Sig[:])) {
		if len(b) >= len(v2Sig) {
			return SignatureV2
		}
		return SignatureNeedMore
	}
	return SignatureNone
}

// isPrefix reports whether the first min(len(b), len(sig)) bytes of b equal those of sig.
func isPrefix(b []byte, sig string) bool {
	m := min(len(b), len(sig))
	return string(b[:m]) == sig[:m]
}

// Parse parses a PROXY header from the start of b.
//
//   - On success it returns the header and n, the header length in bytes. Bytes after n are not
//     part of the header (for v1 they are client payload).
//   - If b is a valid prefix of a header, it returns ErrNeedMore and n is the minimum number of
//     additional bytes needed (for v2: exactly the rest of the fixed part, then exactly the rest
//     of the header).
//   - Otherwise it returns an *Error with one of the fixed reasons, and n is 0.
func Parse(b []byte) (Header, int, error) {
	if len(b) == 0 {
		return Header{}, V1MinLen, ErrNeedMore
	}
	switch b[0] {
	case v1Prefix[0]:
		return parseV1(b)
	case v2Sig[0]:
		return parseV2(b)
	}
	return Header{}, 0, reject(ReasonBadSignature, "not a PROXY header")
}

// --- v1 ---

// errShort is internal: the v1 scanner ran out of bytes.
var errShort = errors.New("short")

type v1scanner struct {
	b []byte // at most V1MaxLen bytes
	i int
}

func (s *v1scanner) next() (byte, error) {
	if s.i >= len(s.b) {
		return 0, errShort
	}
	c := s.b[s.i]
	s.i++
	return c, nil
}

// token reads bytes in class (at most maxLen) and returns them with the first byte not in class.
func (s *v1scanner) token(class func(byte) bool, maxLen int) ([]byte, byte, error) {
	start := s.i
	for {
		c, err := s.next()
		if err != nil {
			return nil, 0, err
		}
		if !class(c) {
			return s.b[start : s.i-1], c, nil
		}
		if s.i-start > maxLen {
			return nil, 0, reject(ReasonBadV1, "field too long")
		}
	}
}

func (s *v1scanner) expectLF() error {
	c, err := s.next()
	if err != nil {
		return err
	}
	if c != '\n' {
		return reject(ReasonBadV1, "CR not followed by LF")
	}
	return nil
}

func isProtoChar(c byte) bool { return c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }
func isV4Char(c byte) bool    { return isDigit(c) || c == '.' }
func isV6Char(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == ':' || c == '.'
}

func parseV1(b []byte) (Header, int, error) {
	if !isPrefix(b, v1Prefix) {
		return Header{}, 0, reject(ReasonBadSignature, "not a PROXY header")
	}
	s := v1scanner{b: b[:min(len(b), V1MaxLen)], i: min(len(b), len(v1Prefix))}
	h, err := s.parse()
	if err == errShort {
		if len(b) >= V1MaxLen {
			return Header{}, 0, reject(ReasonTooLong, "v1 line longer than 107 bytes")
		}
		return Header{}, max(1, V1MinLen-len(b)), ErrNeedMore
	}
	if err != nil {
		return Header{}, 0, err
	}
	return h, s.i, nil
}

func (s *v1scanner) parse() (Header, error) {
	if s.i < len(v1Prefix) {
		return Header{}, errShort
	}
	proto, term, err := s.token(isProtoChar, len("UNKNOWN"))
	if err != nil {
		return Header{}, err
	}
	var addrChar func(byte) bool
	var addrMax int
	var want4 bool
	switch string(proto) {
	case "UNKNOWN":
		if term != '\r' {
			return Header{}, reject(ReasonBadV1, "UNKNOWN must be followed by CRLF")
		}
		if err := s.expectLF(); err != nil {
			return Header{}, err
		}
		return Header{Version: 1, Command: CommandLocal}, nil
	case "TCP4":
		addrChar, addrMax, want4 = isV4Char, len("255.255.255.255"), true
	case "TCP6":
		addrChar, addrMax = isV6Char, len("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")
	default:
		return Header{}, reject(ReasonBadV1, "unknown protocol")
	}
	if term != ' ' {
		return Header{}, reject(ReasonBadV1, "expected space after protocol")
	}
	var addrs [2]netip.Addr
	for k := range addrs {
		tok, term, err := s.token(addrChar, addrMax)
		if err != nil {
			return Header{}, err
		}
		if term != ' ' {
			return Header{}, reject(ReasonBadV1, "expected space after address")
		}
		a, perr := netip.ParseAddr(string(tok))
		if perr != nil || a.Zone() != "" || a.Is4() != want4 {
			return Header{}, reject(ReasonBadV1, "bad address")
		}
		addrs[k] = a
	}
	var ports [2]uint16
	for k := range ports {
		tok, term, err := s.token(isDigit, len("65535"))
		if err != nil {
			return Header{}, err
		}
		wantTerm := byte(' ')
		if k == 1 {
			wantTerm = '\r'
		}
		if term != wantTerm {
			return Header{}, reject(ReasonBadV1, "bad separator after port")
		}
		p, ok := parsePort(tok)
		if !ok {
			return Header{}, reject(ReasonBadV1, "bad port")
		}
		ports[k] = p
	}
	if err := s.expectLF(); err != nil {
		return Header{}, err
	}
	return Header{
		Version:     1,
		Command:     CommandProxy,
		Source:      netip.AddrPortFrom(addrs[0].Unmap(), ports[0]),
		Destination: netip.AddrPortFrom(addrs[1].Unmap(), ports[1]),
	}, nil
}

// parsePort accepts "0" or 1-5 digits without a leading zero, at most 65535.
func parsePort(tok []byte) (uint16, bool) {
	if len(tok) == 0 || len(tok) > 5 || (tok[0] == '0' && len(tok) > 1) {
		return 0, false
	}
	v := 0
	for _, c := range tok {
		if !isDigit(c) {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	if v > 65535 {
		return 0, false
	}
	return uint16(v), true
}

// --- v2 ---

func parseV2(b []byte) (Header, int, error) {
	if !isPrefix(b, string(v2Sig[:])) {
		return Header{}, 0, reject(ReasonBadSignature, "not a PROXY header")
	}
	need := func() (Header, int, error) { return Header{}, V2FixedLen - len(b), ErrNeedMore }
	if len(b) <= 12 {
		return need()
	}
	if b[12]>>4 != 2 {
		return Header{}, 0, reject(ReasonBadVersion, "version is not 2")
	}
	var cmd Command
	switch b[12] & 0x0F {
	case 0x0:
		cmd = CommandLocal
	case 0x1:
		cmd = CommandProxy
	default:
		return Header{}, 0, reject(ReasonBadCommand, "command is neither LOCAL nor PROXY")
	}
	if len(b) <= 13 {
		return need()
	}
	fam := b[13]
	var addrLen int
	switch {
	case cmd == CommandLocal && fam == famUnspec:
		addrLen = 0
	case cmd == CommandProxy && fam == famTCP4:
		addrLen = addrLenV4
	case cmd == CommandProxy && fam == famTCP6:
		addrLen = addrLenV6
	default:
		return Header{}, 0, reject(ReasonBadFamily, "family/transport not allowed for command")
	}
	if len(b) < V2FixedLen {
		return need()
	}
	l := int(binary.BigEndian.Uint16(b[14:16]))
	if l > MaxV2Len {
		return Header{}, 0, reject(ReasonTooLong, "v2 length above 2048")
	}
	if l < addrLen {
		return Header{}, 0, reject(ReasonBadFamily, "v2 length shorter than address block")
	}
	total := V2FixedLen + l
	if len(b) < total {
		return Header{}, total - len(b), ErrNeedMore
	}
	hdr := b[:total]

	h := Header{Version: 2, Command: cmd}
	a := hdr[V2FixedLen:]
	switch fam {
	case famTCP4:
		src := netip.AddrFrom4([4]byte(a[0:4]))
		dst := netip.AddrFrom4([4]byte(a[4:8]))
		h.Source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(a[8:10]))
		h.Destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(a[10:12]))
	case famTCP6:
		src := netip.AddrFrom16([16]byte(a[0:16])).Unmap()
		dst := netip.AddrFrom16([16]byte(a[16:32])).Unmap()
		h.Source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(a[32:34]))
		h.Destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(a[34:36]))
	}

	crcOff := -1
	vpceSeen := false
	count := 0
	for p := V2FixedLen + addrLen; p < total; {
		if total-p < 3 {
			return Header{}, 0, reject(ReasonBadTLV, "truncated TLV header")
		}
		typ := hdr[p]
		vl := int(binary.BigEndian.Uint16(hdr[p+1 : p+3]))
		p += 3
		count++
		if count > MaxTLVs {
			return Header{}, 0, reject(ReasonTooLong, "more than 32 TLVs")
		}
		if vl > total-p {
			return Header{}, 0, reject(ReasonBadTLV, "TLV overruns header")
		}
		v := hdr[p : p+vl]
		switch typ {
		case TypeCRC32C:
			if crcOff >= 0 {
				return Header{}, 0, reject(ReasonBadTLV, "duplicate CRC32C TLV")
			}
			if vl != 4 {
				return Header{}, 0, reject(ReasonBadTLV, "CRC32C TLV length is not 4")
			}
			crcOff = p
		case TypeAWS:
			if vl < 1 {
				return Header{}, 0, reject(ReasonBadTLV, "empty AWS TLV")
			}
			if v[0] == AWSSubtypeVPCEndpointID {
				if vpceSeen {
					return Header{}, 0, reject(ReasonBadTLV, "duplicate AWS VPC endpoint TLV")
				}
				id := v[1:]
				if !validVPCEndpointID(id) {
					return Header{}, 0, reject(ReasonBadTLV, "bad AWS VPC endpoint ID")
				}
				vpceSeen = true
				h.AWSVPCEndpointID = string(id)
			}
		}
		p += vl
	}
	if crcOff >= 0 {
		want := binary.BigEndian.Uint32(hdr[crcOff : crcOff+4])
		if checksum(hdr, crcOff) != want {
			return Header{}, 0, reject(ReasonCRCMismatch, "CRC32C mismatch")
		}
		h.CRC32CVerified = true
	}
	return h, total, nil
}

// checksum computes the CRC32C of hdr with the 4 bytes at off taken as zero.
func checksum(hdr []byte, off int) uint32 {
	var zero [4]byte
	c := crc32.Update(0, castagnoli, hdr[:off])
	c = crc32.Update(c, castagnoli, zero[:])
	return crc32.Update(c, castagnoli, hdr[off+4:])
}

func validVPCEndpointID(id []byte) bool {
	if len(id) == 0 || len(id) > maxVPCEndpointIDLen {
		return false
	}
	for _, c := range id {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

// --- encoder ---

// AppendV2 appends a v2 PROXY header (TCP, no TLVs) for a connection from src to dst. Both
// addresses are Unmap()-ed and their zones dropped. If both are then IPv4 the header uses TCP over
// IPv4; otherwise both are encoded as IPv6, IPv4 addresses in v4-mapped form. It returns
// ErrInvalidAddr, and b unchanged, if either address is invalid.
func AppendV2(b []byte, src, dst netip.AddrPort) ([]byte, error) {
	return appendV2(b, src, dst, famTCP4, famTCP6)
}

// AppendV2UDP is AppendV2 for a UDP datagram (transport DGRAM): a server
// behind a UDP listener with send_proxy_v2 receives one before the payload
// of every datagram.
func AppendV2UDP(b []byte, src, dst netip.AddrPort) ([]byte, error) {
	return appendV2(b, src, dst, famTCP4+1, famTCP6+1)
}

func appendV2(b []byte, src, dst netip.AddrPort, fam4, fam6 byte) ([]byte, error) {
	if !src.Addr().IsValid() || !dst.Addr().IsValid() {
		return b, ErrInvalidAddr
	}
	sa, da := src.Addr().Unmap().WithZone(""), dst.Addr().Unmap().WithZone("")
	b = append(b, v2Sig[:]...)
	if sa.Is4() && da.Is4() {
		b = append(b, verCmdBase|0x1, fam4, 0, addrLenV4)
		b = append(b, sa.AsSlice()...)
		b = append(b, da.AsSlice()...)
	} else {
		b = append(b, verCmdBase|0x1, fam6, 0, addrLenV6)
		s16, d16 := sa.As16(), da.As16()
		b = append(b, s16[:]...)
		b = append(b, d16[:]...)
	}
	b = binary.BigEndian.AppendUint16(b, src.Port())
	b = binary.BigEndian.AppendUint16(b, dst.Port())
	return b, nil
}

// AppendV2Local appends a 16-byte v2 LOCAL header (family UNSPEC, no addresses, no TLVs), as
// sent by health checks to backends with send_proxy_v2.
func AppendV2Local(b []byte) []byte {
	b = append(b, v2Sig[:]...)
	return append(b, verCmdBase|0x0, famUnspec, 0, 0)
}
