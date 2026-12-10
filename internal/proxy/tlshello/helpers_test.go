package tlshello

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

// clientHello captures the ClientHello records crypto/tls sends for cfg.
func clientHello(tb testing.TB, cfg *tls.Config) []byte {
	tb.Helper()
	c, s := net.Pipe()
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = tls.Client(c, cfg).Handshake() // fails once s is closed
		c.Close()
	})
	defer wg.Wait()
	defer s.Close()

	var out []byte
	hs, msgLen := 0, -1
	for msgLen < 0 || hs < msgLen {
		var h [recordHeaderLen]byte
		if _, err := io.ReadFull(s, h[:]); err != nil {
			tb.Fatalf("reading record header: %v", err)
		}
		p := make([]byte, binary.BigEndian.Uint16(h[3:]))
		if _, err := io.ReadFull(s, p); err != nil {
			tb.Fatalf("reading record: %v", err)
		}
		if h[0] != typeHandshake {
			tb.Fatalf("record type %d", h[0])
		}
		out = append(append(out, h[:]...), p...)
		if msgLen < 0 {
			msgLen = handshakeHeaderLen + (int(p[1])<<16 | int(p[2])<<8 | int(p[3]))
		}
		hs += len(p)
	}
	return out
}

// helloCfgs are the crypto/tls configurations of the table tests.
func helloCfgs() map[string]struct {
	cfg *tls.Config
	sni string
} {
	alpn := func(total int) []string {
		var p []string
		for i := 0; total > 0; i++ {
			n := min(250, total)
			p = append(p, strings.Repeat(string(rune('a'+i%26)), n))
			total -= n + 1
		}
		return p
	}
	type c = struct {
		cfg *tls.Config
		sni string
	}
	return map[string]c{
		"tls13": {&tls.Config{ServerName: "www.example.com", MinVersion: tls.VersionTLS13}, "www.example.com"},
		"tls12": {&tls.Config{ServerName: "Mail.Example.ORG", MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}, "Mail.Example.ORG"},
		"no-sni":     {&tls.Config{InsecureSkipVerify: true}, ""},
		"ip-literal": {&tls.Config{ServerName: "192.0.2.1", InsecureSkipVerify: true}, ""},
		"alpn":       {&tls.Config{ServerName: "a.b.c", NextProtos: []string{"h2", "http/1.1"}}, "a.b.c"},
		"classic-x25519": {&tls.Config{ServerName: "x.test", CurvePreferences: []tls.CurveID{tls.X25519},
			NextProtos: []string{"h2"}}, "x.test"},
		// About 16.5 KiB: crypto/tls sends it as two records.
		"two-records": {&tls.Config{ServerName: "big.example.net", NextProtos: alpn(15000)}, "big.example.net"},
		// About 20 KiB: over MaxLen.
		"too-long": {&tls.Config{ServerName: "huge.example.net", NextProtos: alpn(20000)}, ""},
	}
}

// resplit re-frames the handshake payload of b into records whose sizes cycle through sizes (the last record
// takes what is left). It keeps the first record's header version.
func resplit(b []byte, sizes ...int) []byte {
	var payload []byte
	for p := b; len(p) > 0; {
		n := int(binary.BigEndian.Uint16(p[3:]))
		payload = append(payload, p[recordHeaderLen:recordHeaderLen+n]...)
		p = p[recordHeaderLen+n:]
	}
	var out []byte
	for i := 0; len(payload) > 0; i++ {
		n := min(sizes[i%len(sizes)], len(payload))
		out = append(out, typeHandshake, b[1], b[2], byte(n>>8), byte(n))
		out = append(out, payload[:n]...)
		payload = payload[n:]
	}
	return out
}

// hello is a hand-built ClientHello for malformation tests.
type hello struct {
	version    [2]byte
	sessionID  []byte
	suites     []byte
	comp       []byte
	noExt      bool
	exts       []byte // raw extensions block contents
	extLenFix  int    // added to the extensions block length
	msgLenFix  int    // added to the handshake length
	recVersion [2]byte
}

func defHello() hello {
	return hello{
		version:    [2]byte{3, 3},
		sessionID:  make([]byte, 32),
		suites:     []byte{0x13, 0x01, 0xc0, 0x2f},
		comp:       []byte{0},
		recVersion: [2]byte{3, 1},
	}
}

func ext(typ uint16, body []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	return append(b, body...)
}

// sniExt builds a server_name extension from (type, name) entries.
func sniExt(entries ...any) []byte {
	var list []byte
	for i := 0; i < len(entries); i += 2 {
		list = append(list, byte(entries[i].(int)))
		name := entries[i+1].(string)
		list = binary.BigEndian.AppendUint16(list, uint16(len(name)))
		list = append(list, name...)
	}
	body := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	return ext(extServerName, append(body, list...))
}

func (h hello) bytes() []byte {
	body := append([]byte{}, h.version[:]...)
	body = append(body, make([]byte, 32)...)
	body = append(body, byte(len(h.sessionID)))
	body = append(body, h.sessionID...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.suites)))
	body = append(body, h.suites...)
	body = append(body, byte(len(h.comp)))
	body = append(body, h.comp...)
	if !h.noExt {
		body = binary.BigEndian.AppendUint16(body, uint16(len(h.exts)+h.extLenFix))
		body = append(body, h.exts...)
	}
	l := len(body) + h.msgLenFix
	msg := append([]byte{typeClientHello, byte(l >> 16), byte(l >> 8), byte(l)}, body...)
	rec := []byte{typeHandshake, h.recVersion[0], h.recVersion[1], byte(len(msg) >> 8), byte(len(msg))}
	return append(rec, msg...)
}

// subOf returns the offset of s within b's backing array, or -1 when s is not a sub-slice of b.
func subOf(s, b []byte) int {
	if len(s) == 0 || len(s) > len(b) {
		return -1
	}
	for i := 0; i+len(s) <= len(b); i++ {
		if &b[i] == &s[0] {
			return i
		}
	}
	return -1
}
