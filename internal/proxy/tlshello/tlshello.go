// Package tlshello finds the TLS server name (SNI) in a client's first bytes, so that a TCP
// listener can pick a backend without terminating TLS, and routes server names to backends.
//
// The package does no I/O. The proxy buffers what the client has sent, calls Parse on the whole
// buffer after each read, and gets back the server name, "need more bytes" (ErrIncomplete) or an
// error. The buffered bytes are then forwarded to the chosen backend unchanged; Parse never
// modifies its input.
//
// # Prefix consistency
//
// Parse is prefix-consistent: every proper prefix of a complete ClientHello returns
// ErrIncomplete, and once Parse returns a name or an error other than ErrIncomplete for some
// bytes, appending more bytes never changes that result. Bytes after the end of the ClientHello
// message (the rest of its last record, later records, early data) are never looked at.
//
// # Decisions
//
//   - Detection is byte by byte, so non-TLS traffic is rejected with ErrNotTLS from its first
//     bytes: the first record must have content type 22 (handshake), protocol major version 3
//     and minor version 0 to 4, and a length of 1 to 2^14; the first handshake message must be
//     a ClientHello (type 1). SSLv2-compatible hellos are ErrNotTLS.
//   - A ClientHello may span several handshake records (RFC 8446 section 5.1). Every record
//     after the first must also be a handshake record with major version 3, minor version 0 to
//     4 and a length of 1 to 2^14; otherwise the hello is malformed. Records may have
//     different minor versions.
//   - The hello must complete within MaxLen bytes of input, record headers included; ErrTooLong
//     is returned as soon as the record and handshake lengths seen so far show that it cannot.
//   - The ClientHello body is parsed only once the whole message has arrived. Its structure is
//     checked strictly: legacy_version major 3, session_id at most 32 bytes, a non-empty, even
//     cipher_suites list, a non-empty compression_methods list, and, when extensions are
//     present, an extensions block that exactly fills the rest of the message with
//     extensions that exactly fill it. A hello without extensions is valid and has no name.
//     A repeated server_name extension is malformed; other extensions are only skipped.
//   - The server_name extension must hold a non-empty server_name_list that exactly fills it.
//     The first host_name entry (name type 0) is the result; a second host_name is malformed.
//     Entries of other name types are skipped (they share the length-prefixed layout).
//   - A host_name must be 1 to MaxNameLen bytes of printable ASCII (0x21 to 0x7E): NUL,
//     control bytes, space, DEL and non-ASCII bytes are malformed. Nothing else (label syntax,
//     IP literals, a trailing dot) is checked here; the Router treats a trailing dot as absent.
//   - A host_name that straddles a record boundary cannot be returned as a sub-slice of the
//     input: Parse reports ErrSplitName, and ParseScratch copies it into the caller's array.
//
// Error details are fixed strings that never contain input bytes, so they are safe to log.
// Parse does not allocate.
package tlshello

import "errors"

// Limits.
const (
	// MaxLen is the most input bytes Parse will need: a ClientHello, record headers included,
	// that does not end within the first MaxLen bytes is ErrTooLong. It is 16 KiB for the
	// handshake message plus 1 KiB for record and handshake headers, which allows a full 16 KiB
	// ClientHello sent in records of 80 bytes or more, or any hello that fits one maximum-size
	// record. Real ClientHellos are far smaller: about 0.5 KiB classically, about 2 KiB with a
	// post-quantum (ML-KEM) key share.
	MaxLen = 16<<10 + 1<<10
	// MaxNameLen is the longest accepted host_name (the DNS limit for a name in text form).
	MaxNameLen = 255
	// maxRecordLen is the largest TLSPlaintext.length (RFC 8446 section 5.1).
	maxRecordLen = 1 << 14
)

const (
	recordHeaderLen    = 5
	handshakeHeaderLen = 4

	typeHandshake   = 22
	typeClientHello = 1
	extServerName   = 0
	nameTypeHost    = 0
)

// Reason is one of the fixed rejection reasons.
type Reason string

const (
	ReasonNotTLS    Reason = "not_tls"
	ReasonTooLong   Reason = "too_long"
	ReasonMalformed Reason = "malformed"
	ReasonSplitName Reason = "split_name"
)

// Error is a rejection. Detail is a fixed string that never contains input bytes.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "tlshello: " + string(e.Reason)
	}
	return "tlshello: " + string(e.Reason) + ": " + e.Detail
}

// Is makes errors.Is(err, ErrMalformed) (and the other sentinels) match any Error with that
// reason.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Detail == "" && t.Reason == e.Reason
}

// Sentinels for errors.Is. Parse returns errors that match exactly one of them, or
// ErrIncomplete.
var (
	// ErrNotTLS: the input does not start with a TLS handshake record carrying a ClientHello.
	ErrNotTLS = &Error{Reason: ReasonNotTLS}
	// ErrTooLong: the ClientHello cannot end within MaxLen bytes.
	ErrTooLong = &Error{Reason: ReasonTooLong}
	// ErrMalformed: the input is TLS but the record framing or the ClientHello is invalid.
	ErrMalformed = &Error{Reason: ReasonMalformed}
	// ErrSplitName: the host_name straddles a record boundary (Parse only; see ParseScratch).
	ErrSplitName = &Error{Reason: ReasonSplitName}
)

// ErrIncomplete is returned when the input is a valid prefix of a ClientHello and more bytes are
// needed.
var ErrIncomplete = errors.New("tlshello: need more bytes")

// Fixed errors, preallocated so that Parse never allocates.
var (
	errRecordType     = &Error{ReasonNotTLS, "not a handshake record"}
	errRecordVersion  = &Error{ReasonNotTLS, "bad record version"}
	errRecordLen      = &Error{ReasonNotTLS, "bad record length"}
	errNotClientHello = &Error{ReasonNotTLS, "first handshake message is not a ClientHello"}

	errTooLong = &Error{ReasonTooLong, "ClientHello does not end within MaxLen bytes"}

	errNextType      = &Error{ReasonMalformed, "non-handshake record inside ClientHello"}
	errNextVersion   = &Error{ReasonMalformed, "bad record version inside ClientHello"}
	errNextLen       = &Error{ReasonMalformed, "bad record length inside ClientHello"}
	errShort         = &Error{ReasonMalformed, "field runs past the end of the ClientHello"}
	errVersion       = &Error{ReasonMalformed, "bad legacy_version"}
	errSessionID     = &Error{ReasonMalformed, "session_id longer than 32 bytes"}
	errCipherSuites  = &Error{ReasonMalformed, "empty or odd-length cipher_suites"}
	errCompression   = &Error{ReasonMalformed, "empty compression_methods"}
	errExtensions    = &Error{ReasonMalformed, "extensions do not fill the ClientHello"}
	errExtLen        = &Error{ReasonMalformed, "extension runs past the extensions block"}
	errDupSNI        = &Error{ReasonMalformed, "repeated server_name extension"}
	errSNIList       = &Error{ReasonMalformed, "bad server_name_list length"}
	errSNIEntry      = &Error{ReasonMalformed, "server_name entry runs past the list"}
	errDupHostName   = &Error{ReasonMalformed, "repeated host_name"}
	errNameLen       = &Error{ReasonMalformed, "host_name empty or longer than 255 bytes"}
	errNameByte      = &Error{ReasonMalformed, "host_name has a byte outside printable ASCII"}
	errSplitHostName = &Error{ReasonSplitName, "host_name straddles a record boundary"}
)

// Parse reports the server name of the ClientHello at the start of b, everything received so
// far from the client.
//
// On success sni is the host_name of the server_name extension, a sub-slice of b (not a copy),
// or nil when the ClientHello has no server_name extension (valid: the caller uses its default
// backend). Otherwise err is ErrIncomplete, or matches ErrNotTLS, ErrTooLong, ErrMalformed or
// ErrSplitName under errors.Is. Parse does not allocate.
func Parse(b []byte) (sni []byte, err error) {
	return parse(b, nil)
}

// ParseScratch is Parse, except that a host_name straddling a record boundary is copied into
// scratch and returned as a sub-slice of it instead of failing with ErrSplitName. Clients
// rarely split a ClientHello across records (some do it to evade middleboxes); a proxy that
// must route them passes a scratch array. sni is a sub-slice of b whenever the name is
// contiguous in b.
func ParseScratch(b []byte, scratch *[MaxNameLen]byte) (sni []byte, err error) {
	return parse(b, scratch)
}

func parse(b []byte, scratch *[MaxNameLen]byte) ([]byte, error) {
	msgLen, err := frame(b)
	if err != nil {
		return nil, err
	}
	return parseHello(b, msgLen, scratch)
}

// frame walks the record layer. It returns the handshake message length (header included)
// once the whole ClientHello is within b, ErrIncomplete while b is a valid prefix, or a
// framing error.
func frame(b []byte) (int, error) {
	var hs [handshakeHeaderLen]byte
	seen := 0    // handshake bytes seen so far, header included
	msgLen := -1 // handshake message length, header included, once known
	pos := 0     // start of the current record header
	for first := true; ; first = false {
		eType, eVer, eLen := errNextType, errNextVersion, errNextLen
		if first {
			eType, eVer, eLen = errRecordType, errRecordVersion, errRecordLen
		}
		avail := len(b) - pos
		if avail >= 1 && b[pos] != typeHandshake {
			return 0, eType
		}
		if avail >= 2 && b[pos+1] != 3 {
			return 0, eVer
		}
		if avail >= 3 && b[pos+2] > 4 {
			return 0, eVer
		}
		if avail < recordHeaderLen {
			still := 1
			if msgLen >= 0 {
				still = msgLen - seen
			}
			return 0, incomplete(pos + recordsNeed(still))
		}
		rlen := int(b[pos+3])<<8 | int(b[pos+4])
		if rlen == 0 || rlen > maxRecordLen {
			return 0, eLen
		}
		start := pos + recordHeaderLen
		recEnd := start + rlen
		got := min(recEnd, len(b))

		i := start
		for ; i < got && seen < handshakeHeaderLen; i++ {
			if seen == 0 && b[i] != typeClientHello {
				return 0, errNotClientHello
			}
			hs[seen] = b[i]
			seen++
			if seen == handshakeHeaderLen {
				msgLen = handshakeHeaderLen + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
			}
		}
		seen += got - i
		if msgLen >= 0 && seen >= msgLen {
			return msgLen, nil
		}

		// Smallest total input that could still complete the hello.
		need := len(b) + 1
		if msgLen >= 0 {
			still := msgLen - seen
			if room := recEnd - got; still <= room {
				need = got + still
			} else {
				need = recEnd + recordsNeed(still-room)
			}
		}
		if got < recEnd {
			return 0, incomplete(need)
		}
		if need > MaxLen {
			return 0, errTooLong
		}
		pos = recEnd
	}
}

// recordsNeed is the fewest bytes, headers included, of records carrying n payload bytes.
func recordsNeed(n int) int {
	return n + recordHeaderLen*((n+maxRecordLen-1)/maxRecordLen)
}

func incomplete(need int) error {
	if need > MaxLen {
		return errTooLong
	}
	return ErrIncomplete
}

// reader reads the handshake message across records whose headers frame already validated
// and which hold the whole message, so only the message bounds (left) need checking.
type reader struct {
	b      []byte
	pos    int // next byte
	recEnd int // end of the current record's payload
	left   int // message bytes not yet read
}

// hop moves past a record header when the current record is used up. Callers ensure left > 0,
// so a further record exists.
func (r *reader) hop() {
	for r.pos == r.recEnd {
		h := r.recEnd
		r.pos = h + recordHeaderLen
		r.recEnd = r.pos + (int(r.b[h+3])<<8 | int(r.b[h+4]))
	}
}

func (r *reader) u8() (int, bool) {
	if r.left < 1 {
		return 0, false
	}
	r.hop()
	v := r.b[r.pos]
	r.pos++
	r.left--
	return int(v), true
}

func (r *reader) u16() (int, bool) {
	hi, ok1 := r.u8()
	lo, ok2 := r.u8()
	return hi<<8 | lo, ok1 && ok2
}

func (r *reader) skip(n int) bool {
	if n > r.left {
		return false
	}
	r.left -= n
	for n > 0 {
		r.hop()
		k := min(n, r.recEnd-r.pos)
		r.pos += k
		n -= k
	}
	return true
}

// name reads an n-byte host_name (n <= r.left, n <= MaxNameLen). It returns the name as a
// sub-slice of b when contiguous; otherwise it copies it into scratch (when given) and reports
// split. It checks every byte.
func (r *reader) name(n int, scratch *[MaxNameLen]byte) (out []byte, split bool, err error) {
	r.hop()
	if r.recEnd-r.pos >= n {
		out = r.b[r.pos : r.pos+n]
		r.pos += n
		r.left -= n
		for _, c := range out {
			if c < 0x21 || c > 0x7e {
				return nil, false, errNameByte
			}
		}
		return out, false, nil
	}
	for i := range n {
		c, _ := r.u8()
		if c < 0x21 || c > 0x7e {
			return nil, false, errNameByte
		}
		if scratch != nil {
			scratch[i] = byte(c)
		}
	}
	if scratch != nil {
		out = scratch[:n]
	}
	return out, true, nil
}

func parseHello(b []byte, msgLen int, scratch *[MaxNameLen]byte) ([]byte, error) {
	rlen := int(b[3])<<8 | int(b[4])
	r := reader{b: b, pos: recordHeaderLen, recEnd: recordHeaderLen + rlen, left: msgLen}
	r.skip(handshakeHeaderLen)

	if v, ok := r.u8(); !ok {
		return nil, errShort
	} else if v != 3 {
		return nil, errVersion
	}
	if !r.skip(1 + 32) { // legacy_version minor, random
		return nil, errShort
	}
	n, ok := r.u8()
	if !ok {
		return nil, errShort
	}
	if n > 32 {
		return nil, errSessionID
	}
	if !r.skip(n) {
		return nil, errShort
	}
	if n, ok = r.u16(); !ok || !r.skip(n) {
		return nil, errShort
	}
	if n == 0 || n%2 != 0 {
		return nil, errCipherSuites
	}
	if n, ok = r.u8(); !ok || !r.skip(n) {
		return nil, errShort
	}
	if n == 0 {
		return nil, errCompression
	}
	if r.left == 0 {
		return nil, nil // no extensions
	}
	if n, ok = r.u16(); !ok {
		return nil, errShort
	}
	if n != r.left {
		return nil, errExtensions
	}

	var sni []byte
	sawSNI, split := false, false
	for r.left > 0 {
		if r.left < 4 {
			return nil, errExtLen
		}
		typ, _ := r.u16()
		l, _ := r.u16()
		if l > r.left {
			return nil, errExtLen
		}
		if typ != extServerName {
			r.skip(l)
			continue
		}
		if sawSNI {
			return nil, errDupSNI
		}
		sawSNI = true
		if l < 2 {
			return nil, errSNIList
		}
		list, _ := r.u16()
		if list == 0 || list != l-2 {
			return nil, errSNIList
		}
		for list > 0 {
			if list < 3 {
				return nil, errSNIEntry
			}
			nt, _ := r.u8()
			nl, _ := r.u16()
			list -= 3
			if nl > list {
				return nil, errSNIEntry
			}
			list -= nl
			if nt != nameTypeHost {
				r.skip(nl)
				continue
			}
			if sni != nil || split {
				return nil, errDupHostName
			}
			if nl == 0 || nl > MaxNameLen {
				return nil, errNameLen
			}
			var err error
			if sni, split, err = r.name(nl, scratch); err != nil {
				return nil, err
			}
		}
	}
	if split && scratch == nil {
		return nil, errSplitHostName
	}
	return sni, nil
}
