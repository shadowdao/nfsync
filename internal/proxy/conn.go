package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/clientlimit"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
	"github.com/shadowdao/nfsync/internal/proxy/tlshello"
)

// Close reasons (the proxy_conn event's close field).
const (
	closeClientFin = "client_fin"
	closeServerFin = "server_fin"
	closeClientRst = "client_rst"
	closeServerRst = "server_rst"
	closeIdle      = "idle_timeout"
	closeRevoked   = "revoked"
	closeDrain     = "drain"
	closeError     = "error"
)

// copyRound bounds one copy round, so each direction reports progress and
// refreshes its deadline regularly (section 4.4). With splice the round is
// also bounded by roundMaxWait.
const (
	copyRound    = 1 << 20
	roundMaxWait = 5 * time.Second
)

// conn is an established (proxied) connection, registered for revocation
// and drain.
type conn struct {
	id       uint64
	listener string
	client   netip.Addr
	cc, sc   *net.TCPConn // goroutine engine
	ev       *loopConn    // event-loop engine
	uf       *udpFlow     // UDP flow

	lastActivity atomic.Int64 // unix nanos, either direction
	mu           sync.Mutex
	reason       string // set by the first abort
}

func (c *conn) touch() { c.lastActivity.Store(time.Now().UnixNano()) }

// abort closes both sides with reason (first reason wins). Revocation
// resets the client side so that a client behind a load balancer notices
// at once.
func (c *conn) abort(reason string) {
	if !c.setReason(reason) {
		return
	}
	if ec := c.ev; ec != nil {
		ec.l.post(func() { ec.kill(c) })
		return
	}
	if f := c.uf; f != nil {
		f.u.l.post(func() { f.kill(c) })
		return
	}
	if reason == closeRevoked {
		_ = c.cc.SetLinger(0)
	}
	_ = c.cc.Close()
	_ = c.sc.Close()
}

// setReason records reason unless one is set; it reports whether it did.
func (c *conn) setReason(reason string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reason != "" {
		return false
	}
	c.reason = reason
	return true
}

func (c *conn) abortReason() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reason
}

// connTable is a sharded set of established connections.
type connTable struct {
	shards [16]struct {
		mu sync.Mutex
		m  map[uint64]*conn
	}
	n atomic.Int64
}

func (t *connTable) init() {
	for i := range t.shards {
		t.shards[i].m = map[uint64]*conn{}
	}
}

func (t *connTable) add(c *conn) {
	s := &t.shards[c.id%16]
	s.mu.Lock()
	s.m[c.id] = c
	s.mu.Unlock()
	t.n.Add(1)
}

func (t *connTable) remove(c *conn) {
	s := &t.shards[c.id%16]
	s.mu.Lock()
	delete(s.m, c.id)
	s.mu.Unlock()
	t.n.Add(-1)
}

// each calls f for every connection; f must not block.
func (t *connTable) each(f func(*conn)) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		cs := make([]*conn, 0, len(s.m))
		for _, c := range s.m {
			cs = append(cs, c)
		}
		s.mu.Unlock()
		for _, c := range cs {
			f(c)
		}
	}
}

func (t *connTable) len() int { return int(t.n.Load()) }

// connEvent accumulates the fields of a proxy_conn event.
type connEvent struct {
	listener, verdict, reason, header, vpce, close string
	client, peer                                   netip.AddrPort
	up                                             Upstream
	in, out                                        int64
	start                                          time.Time
}

func (p *Proxy) logConn(e *connEvent, cfg *handoff.Config) { p.logConnTo(e, cfg, p.log) }

// logConnTo counts and logs a connection event to log (an event loop's
// queueing logger, or p.log).
func (p *Proxy) logConnTo(e *connEvent, cfg *handoff.Config, log *slog.Logger) {
	p.m.Connection(e.listener, e.verdict)
	level := handoff.LogAll
	if cfg != nil {
		level = cfg.Local.LogConnections
	}
	denial := e.verdict != VerdictAllow
	if level == handoff.LogNone || (level == handoff.LogDenied && !denial) {
		return
	}
	ok, sum := p.logs.allow(e.listener, denial, p.logRate())
	p.logSuppressed(sum, log)
	if !ok {
		return
	}
	attrs := []slog.Attr{events.Attr(evConn),
		slog.String("listener", e.listener),
		slog.String("client", e.client.String()),
		slog.String("peer", e.peer.String()),
		slog.String("proxy_header", e.header),
		slog.String("verdict", e.verdict),
	}
	if e.vpce != "" {
		attrs = append(attrs, slog.String("aws_vpce", e.vpce))
	}
	if e.reason != "" {
		attrs = append(attrs, slog.String("reason", e.reason))
	}
	if e.up.Server != "" {
		attrs = append(attrs, slog.String("backend", e.up.Backend), slog.String("server", e.up.Server),
			slog.String("server_addr", e.up.Addr.String()),
			slog.Float64("connect_ms", float64(e.up.ConnectTime.Microseconds())/1000))
	}
	if e.verdict == VerdictAllow {
		attrs = append(attrs, slog.Int64("bytes_in", e.in), slog.Int64("bytes_out", e.out),
			slog.Int64("duration_ms", time.Since(e.start).Milliseconds()), slog.String("close", e.close))
	}
	if cfg != nil {
		attrs = append(attrs, slog.Int64("manifest_version", cfg.ManifestVersion))
	}
	msg := "connection closed"
	if denial {
		msg = "connection refused"
	}
	log.LogAttrs(context.Background(), slog.LevelInfo, msg, attrs...)
}

// readHello reads the client's first bytes until they hold a complete TLS
// ClientHello, are not one, or deadline passes, and routes by the server
// name. ok is false when the client closed first.
func readHello(cc *net.TCPConn, r *tlshello.Router, deadline time.Time) (hello []byte, backend string, ok bool) {
	buf := make([]byte, 0, tlshello.MaxLen)
	var scratch [tlshello.MaxNameLen]byte
	_ = cc.SetReadDeadline(deadline)
	defer func() { _ = cc.SetReadDeadline(time.Time{}) }()
	for {
		sni, err := tlshello.ParseScratch(buf, &scratch)
		if !errors.Is(err, tlshello.ErrIncomplete) || len(buf) == cap(buf) {
			if err != nil {
				sni = nil
			}
			return buf, r.Backend(sni), true
		}
		n, rerr := cc.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() {
				// Server-speaks-first protocols send nothing: route what there is.
				return buf, r.Backend(nil), true
			}
			return nil, "", false
		}
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		ap := t.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// handle serves one accepted connection of listener name.
func (p *Proxy) handle(nc net.Conn, name string, s *socket) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			p.m.Panic()
			p.log.Error("proxy connection handler panicked", "listener", name, "panic", fmt.Sprint(r),
				"stack", string(debug.Stack()))
			_ = nc.Close()
		}
	}()
	cc, ok := nc.(*net.TCPConn)
	if !ok {
		_ = nc.Close()
		return
	}
	snap := p.snap.Load()
	pol := snap.policies[name]
	if pol == nil {
		_ = cc.Close()
		return
	}
	// Go enables TCP_NODELAY on every TCP connection.
	s.keepAlive(cc)
	peer := addrPort(cc.RemoteAddr())
	dst := addrPort(cc.LocalAddr())
	ev := &connEvent{listener: name, peer: peer, client: peer, header: "none", start: start}
	if pol.l.AcceptProxy {
		h, err := readHeader(cc, start.Add(snap.cfg.Proxy.Timeouts.ProxyHeader.D()))
		if err != nil {
			reason := string(proxyproto.ReasonOf(err))
			p.m.HeaderError(name, reason)
			ev.verdict, ev.reason = VerdictBadHeader, reason
			p.logConn(ev, snap.cfg)
			_ = cc.Close()
			return
		}
		ev.header = fmt.Sprintf("v%d", h.Version)
		ev.vpce = h.AWSVPCEndpointID
		if h.Command == proxyproto.CommandProxy {
			ev.client = h.Source
			dst = h.Destination
		} else {
			ev.header = "local"
		}
	}
	client := ev.client.Addr()
	now := p.o.Now()
	verdict, reason := pol.admit(client, p.stateOf(pol, now), now)
	if verdict != VerdictAllow {
		ev.verdict, ev.reason = verdict, reason
		p.logConn(ev, snap.cfg)
		_ = cc.Close()
		return
	}
	ev.reason = reason // "failed_open" or ""
	if ct := p.clientTable(name, pol.l.PerClient); ct != nil {
		res, tracked := ct.Acquire(client, time.Now().UnixNano())
		if res != clientlimit.OK {
			ev.verdict, ev.reason = VerdictLimited, perClientReason(res)
			p.logConn(ev, snap.cfg)
			_ = cc.Close()
			return
		}
		if tracked {
			defer ct.Release(client)
		}
	}
	beName := pol.l.Backend
	var hello []byte
	if pol.router != nil {
		var ok bool
		if hello, beName, ok = readHello(cc, pol.router, time.Now().Add(snap.cfg.Proxy.Timeouts.ClientHello.Or(handoff.DefaultClientHelloTimeout))); !ok {
			ev.verdict, ev.reason = VerdictBadHeader, "client_hello_eof"
			p.logConn(ev, snap.cfg)
			_ = cc.Close()
			return
		}
		if beName == "" {
			ev.verdict = VerdictNoRoute
			p.logConn(ev, snap.cfg)
			_ = cc.Close()
			return
		}
	}
	be := snap.backends[beName]
	var hdr []byte
	if be.SendProxyV2 {
		hdr, _ = proxyproto.AppendV2(nil, ev.client, dst)
	}
	hdr = append(hdr, hello...) // written to the server first, like the header
	t := snap.cfg.Proxy.Timeouts
	// No context of its own: every attempt has its connect timeout, which
	// bounds Connect (a timer context per connection was measurable).
	sconn, up, release, err := p.o.Connector.Connect(context.Background(), be.Name, client, hdr)
	if err != nil {
		ev.verdict, ev.reason = VerdictConnectFailed, err.Error()
		if errors.Is(err, ErrNoServer) {
			ev.verdict, ev.reason = VerdictNoServer, ""
			if errors.Is(err, backend.ErrQueueTimeout) {
				ev.reason = "queue_timeout"
			}
		}
		p.logConn(ev, snap.cfg)
		_ = cc.Close()
		return
	}
	defer release()
	ev.up = up
	sc, ok := sconn.(*net.TCPConn)
	if !ok {
		_ = sconn.Close()
		_ = cc.Close()
		ev.verdict, ev.reason = VerdictConnectFailed, "not a TCP connection"
		p.logConn(ev, snap.cfg)
		return
	}
	c := &conn{id: p.nextID.Add(1), listener: name, client: client, cc: cc, sc: sc}
	c.touch()
	p.conns.add(c)
	defer p.conns.remove(c)
	// A config swap or state change between the decision and add() could
	// have missed this connection: re-check against what is current now.
	if cur := p.snap.Load(); cur != snap || p.stateOf(pol, p.o.Now()) != p.stateOf(pol, now) {
		if np := cur.policies[name]; np == nil || !np.keeps(client, p.stateOf(np, p.o.Now()), p.o.Now()) {
			c.abort(closeRevoked)
		}
	}
	ev.verdict = VerdictAllow
	ev.in, ev.out, ev.close = p.pipe(c, t)
	p.m.Closed(name, ev.in, ev.out, time.Since(start))
	p.logConn(ev, snap.cfg)
}

// readHeader reads exactly one PROXY header, never past its end, by the
// absolute deadline.
func readHeader(c *net.TCPConn, deadline time.Time) (proxyproto.Header, error) {
	_ = c.SetReadDeadline(deadline)
	defer c.SetReadDeadline(time.Time{})
	buf := make([]byte, 0, proxyproto.MaxV2HeaderLen)
	for {
		h, n, err := proxyproto.Parse(buf)
		if err == nil {
			return h, nil
		}
		if !errors.Is(err, proxyproto.ErrNeedMore) {
			return h, err
		}
		if len(buf)+n > cap(buf) {
			return h, &proxyproto.Error{Reason: proxyproto.ReasonTooLong}
		}
		got, rerr := io.ReadFull(c, buf[len(buf):len(buf)+n])
		buf = buf[:len(buf)+got]
		if rerr != nil {
			if errors.Is(rerr, os.ErrDeadlineExceeded) {
				return h, &proxyproto.Error{Reason: proxyproto.ReasonTimeout}
			}
			return h, &proxyproto.Error{Reason: proxyproto.ReasonEOF}
		}
	}
}

// pipe copies both directions until both are done or one fails, and
// returns the bytes client→server, server→client and the close reason.
func (p *Proxy) pipe(c *conn, t handoff.Timeouts) (in, out int64, reason string) {
	var nIn, nOut atomic.Int64
	var firstSide atomic.Pointer[string]
	// end records the first direction to finish and, on a failure, ends
	// the connection at once, so the other direction stops waiting.
	end := func(side, how string) {
		firstSide.CompareAndSwap(nil, &side)
		if how != "fin" {
			c.failFrom(side, how)
		}
	}
	// Client→server gets a goroutine; server→client runs in this one (one
	// goroutine fewer per connection). Clients usually finish first (the
	// server answers, then the client closes or resets), so the goroutine
	// has normally exited by the time this one waits for it, and the wait
	// costs no wakeup.
	done := make(chan struct{})
	go func() {
		end("client", copyDir(c, c.cc, c.sc, t.Client.D(), &nIn))
		close(done)
	}()
	end("server", copyDir(c, c.sc, c.cc, t.Server.D(), &nOut))
	<-done
	_ = c.cc.Close()
	_ = c.sc.Close()
	reason = c.abortReason()
	if reason == "" {
		reason = *firstSide.Load() + "_fin"
	}
	return nIn.Load(), nOut.Load(), reason
}

// failFrom ends the connection after a failure seen while reading side.
func (c *conn) failFrom(side, how string) {
	switch how {
	case "rst":
		// Propagate the reset to the other peer.
		if side == "client" {
			_ = c.sc.SetLinger(0)
			c.abort(closeClientRst)
		} else {
			_ = c.cc.SetLinger(0)
			c.abort(closeServerRst)
		}
	case "idle":
		c.abort(closeIdle)
	default:
		c.abort(closeError)
	}
}
