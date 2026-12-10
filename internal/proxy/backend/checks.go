package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// MaxCheckReply bounds what a tcp or http check reads from a server.
const MaxCheckReply = 4 << 10

// CheckUserAgent is the User-Agent of http checks.
const CheckUserAgent = "nfsync-proxy-check"

// parseCheck converts a handoff check into a checkSpec. Errors end up in spec.bad.
func parseCheck(h handoff.HealthCheck) checkSpec {
	sp := checkSpec{typ: h.Type, tls: h.TLS}
	if sp.typ == "" {
		sp.typ = config.HealthCheckTCP
	}
	var errs []string
	switch sp.typ {
	case config.HealthCheckTCP, config.HealthCheckHTTP, config.HealthCheckUDP:
	default:
		errs = append(errs, fmt.Sprintf("unknown check type %q", sp.typ))
	}
	if h.Port < 0 || h.Port > 65535 {
		errs = append(errs, fmt.Sprintf("check port %d is not in 0-65535", h.Port))
	} else {
		sp.port = uint16(h.Port)
	}
	if b, err := hex.DecodeString(h.Send); err != nil {
		errs = append(errs, "send is not hex")
	} else {
		sp.send = string(b)
	}
	if b, err := hex.DecodeString(h.Expect); err != nil {
		errs = append(errs, "expect is not hex")
	} else {
		sp.expect = string(b)
	}
	if sp.typ == config.HealthCheckHTTP {
		sp.path = "/"
		if h.HTTP != nil {
			if h.HTTP.Path != "" {
				sp.path = h.HTTP.Path
			}
			sp.host = h.HTTP.Host
			codes := make([]string, len(h.HTTP.ExpectStatus))
			for i, c := range h.HTTP.ExpectStatus {
				codes[i] = strconv.Itoa(c)
			}
			sp.status = strings.Join(codes, ",")
		}
		if strings.ContainsAny(sp.path+sp.host, " \r\n") {
			errs = append(errs, "http path or host contains spaces or line breaks")
		}
		sp.send, sp.expect = "", "" // not used by http checks
	}
	if sp.typ == config.HealthCheckUDP {
		sp.tls = false
	}
	sp.bad = strings.Join(errs, "; ")
	return sp
}

// checkKey returns the probe key of s at address a with spec.
func (s *server) checkKey(a netip.AddrPort, spec checkSpec) checkKey {
	if spec.port != 0 {
		a = netip.AddrPortFrom(a.Addr(), spec.port)
	}
	k := checkKey{addr: a, sendProxy: s.id.sendProxy, spec: spec}
	if spec.typ == config.HealthCheckHTTP && spec.host == "" {
		k.spec.host = s.hostname
		if strings.Contains(s.hostname, ":") {
			k.spec.host = "[" + s.hostname + "]"
		}
	}
	if spec.tls {
		switch {
		case spec.typ == config.HealthCheckHTTP && spec.host != "":
			k.sni = spec.host
		case s.host != "":
			k.sni = strings.TrimSuffix(s.host, ".")
		}
	}
	return k
}

// probe runs one health check.
func (m *Manager) probe(ctx context.Context, k checkKey) error {
	if k.spec.bad != "" {
		return errors.New(k.spec.bad)
	}
	if k.spec.typ == config.HealthCheckUDP {
		return m.probeUDP(ctx, k)
	}
	raw, err := m.dial(ctx, "tcp", k.addr.String())
	if err != nil {
		return err
	}
	conn := raw
	defer func() { conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if k.sendProxy {
		if _, err := conn.Write(proxyproto.AppendV2Local(nil)); err != nil {
			return fmt.Errorf("write PROXY header: %w", err)
		}
	}
	if k.spec.tls {
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: k.sni}) //nolint:gosec // liveness only
		conn = tc
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("TLS handshake: %w", err)
		}
	}
	if k.spec.typ == config.HealthCheckHTTP {
		return httpCheck(conn, k.spec)
	}
	if k.spec.send != "" {
		if _, err := conn.Write([]byte(k.spec.send)); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
	if k.spec.expect != "" {
		return expectReply(conn, []byte(k.spec.expect))
	}
	return nil
}

// expectReply reads from conn until expect occurs (pass), or EOF, the deadline or
// MaxCheckReply bytes (fail).
func expectReply(conn net.Conn, expect []byte) error {
	buf := make([]byte, 0, MaxCheckReply)
	for len(buf) < MaxCheckReply {
		n, err := conn.Read(buf[len(buf):MaxCheckReply])
		buf = buf[:len(buf)+n]
		if bytes.Contains(buf, expect) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("expected reply not received: %w", err)
		}
	}
	return fmt.Errorf("expected reply not in the first %d bytes", MaxCheckReply)
}

// httpCheck sends the request and checks the status line.
func httpCheck(conn net.Conn, sp checkSpec) error {
	req := "GET " + sp.path + " HTTP/1.1\r\nHost: " + sp.host + "\r\nUser-Agent: " + CheckUserAgent +
		"\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return fmt.Errorf("write request: %w", err)
	}
	buf := make([]byte, 0, MaxCheckReply)
	var line []byte
	for {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			line = bytes.TrimRight(buf[:i], "\r")
			break
		}
		if len(buf) == MaxCheckReply {
			return errors.New("http: status line too long")
		}
		n, err := conn.Read(buf[len(buf):MaxCheckReply])
		buf = buf[:len(buf)+n]
		if err != nil && bytes.IndexByte(buf, '\n') < 0 {
			return fmt.Errorf("http: no status line: %w", err)
		}
	}
	code, err := parseStatusLine(line)
	if err != nil {
		return err
	}
	if sp.status == "" {
		if code >= 200 && code <= 399 {
			return nil
		}
	} else if slices.Contains(strings.Split(sp.status, ","), strconv.Itoa(code)) {
		return nil
	}
	return fmt.Errorf("http: status %d", code)
}

// parseStatusLine returns the code of "HTTP/1.x NNN reason".
func parseStatusLine(line []byte) (int, error) {
	proto, rest, ok := bytes.Cut(line, []byte(" "))
	if !ok || !bytes.HasPrefix(proto, []byte("HTTP/")) || len(rest) < 3 || (len(rest) > 3 && rest[3] != ' ') {
		return 0, fmt.Errorf("http: bad status line %q", truncate(line, 64))
	}
	code, err := strconv.Atoi(string(rest[:3]))
	if err != nil || code < 100 {
		return 0, fmt.Errorf("http: bad status line %q", truncate(line, 64))
	}
	return code, nil
}

func truncate(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// probeUDP sends the payload (after a PROXY v2 LOCAL header with send_proxy_v2) on a connected
// UDP socket and waits for a reply containing expect (any reply when empty). ICMP port
// unreachable fails at once.
func (m *Manager) probeUDP(ctx context.Context, k checkKey) error {
	conn, err := m.dialUDP(ctx, "udp", k.addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	var payload []byte
	if k.sendProxy {
		payload = proxyproto.AppendV2Local(payload)
	}
	payload = append(payload, k.spec.send...)
	if _, err := conn.Write(payload); err != nil {
		return portError("send", err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return portError("no reply", err)
		}
		if k.spec.expect == "" || bytes.Contains(buf[:n], []byte(k.spec.expect)) {
			return nil
		}
	}
}

func portError(what string, err error) error {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("%s: port unreachable: %w", what, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}
