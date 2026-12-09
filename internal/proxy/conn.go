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
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/events"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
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
	cc, sc   *net.TCPConn

	lastActivity atomic.Int64 // unix nanos, either direction
	mu           sync.Mutex
	reason       string // set by the first abort
}

func (c *conn) touch() { c.lastActivity.Store(time.Now().UnixNano()) }

// abort closes both sides with reason (first reason wins). Revocation
// resets the client side so that a client behind a load balancer notices
// at once.
func (c *conn) abort(reason string) {
	c.mu.Lock()
	if c.reason != "" {
		c.mu.Unlock()
		return
	}
	c.reason = reason
	c.mu.Unlock()
	if reason == closeRevoked {
		_ = c.cc.SetLinger(0)
	}
	_ = c.cc.Close()
	_ = c.sc.Close()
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

func (p *Proxy) logConn(e *connEvent, cfg *handoff.Config) {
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
	p.logSuppressed(sum)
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
	p.log.LogAttrs(context.Background(), slog.LevelInfo, msg, attrs...)
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		ap := t.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// handle serves one accepted connection of listener name.
func (p *Proxy) handle(nc net.Conn, name string) {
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
	_ = cc.SetNoDelay(true)
	_ = cc.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 60 * time.Second, Interval: 15 * time.Second, Count: 4})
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
	be := snap.backends[pol.l.Backend]
	var hdr []byte
	if be.SendProxyV2 {
		hdr, _ = proxyproto.AppendV2(nil, ev.client, dst)
	}
	t := snap.cfg.Proxy.Timeouts
	ctx, cancel := context.WithTimeout(context.Background(), 3*t.Connect.D()+time.Second)
	sconn, up, release, err := p.o.Connector.Connect(ctx, be.Name, client, hdr)
	cancel()
	if err != nil {
		ev.verdict, ev.reason = VerdictConnectFailed, err.Error()
		if errors.Is(err, ErrNoServer) {
			ev.verdict, ev.reason = VerdictNoServer, ""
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
	_ = sc.SetNoDelay(true)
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
	type result struct {
		side, how string // side: "client" or "server"; how: "fin", "rst", "idle", "error"
	}
	var nIn, nOut atomic.Int64
	results := make(chan result, 2)
	go func() {
		results <- result{"server", copyDir(c, c.sc, c.cc, t.Server.D(), &nOut)}
	}()
	go func() {
		results <- result{"client", copyDir(c, c.cc, c.sc, t.Client.D(), &nIn)}
	}()
	first := <-results
	if first.how != "fin" {
		c.failFrom(first.side, first.how)
		<-results
	} else if second := <-results; second.how != "fin" {
		c.failFrom(second.side, second.how)
	}
	_ = c.cc.Close()
	_ = c.sc.Close()
	reason = c.abortReason()
	if reason == "" {
		reason = first.side + "_fin"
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

// copyDir copies src→dst in bounded rounds (section 4.4). It returns
// "fin" after EOF (having half-closed dst), "rst" on a reset by src's
// peer, "idle" when the connection was idle in both directions for idle,
// or "error".
func copyDir(c *conn, src, dst *net.TCPConn, idle time.Duration, n *atomic.Int64) string {
	round := min(idle, roundMaxWait)
	for {
		start := time.Now()
		_ = src.SetReadDeadline(start.Add(round))
		// The write deadline is one round longer than the read deadline,
		// so the two cannot be confused when round == idle.
		_ = dst.SetWriteDeadline(start.Add(idle + round))
		// io.Copy into a *net.TCPConn from a LimitedReader over a
		// *net.TCPConn uses splice(2); any other wrapper would disable it.
		k, err := io.Copy(dst, &io.LimitedReader{R: src, N: copyRound})
		if k > 0 {
			n.Add(k)
			c.touch()
		}
		switch {
		case err == nil && k == copyRound:
			continue
		case err == nil:
			_ = dst.CloseWrite()
			return "fin"
		case errors.Is(err, os.ErrDeadlineExceeded):
			if k > 0 {
				continue
			}
			if time.Since(start) >= idle+round {
				return "idle" // dst accepted no data for longer than the timeout
			}
			// No bytes this round. The other direction reports at least
			// every round, so allow one extra round before deciding.
			last := time.Unix(0, c.lastActivity.Load())
			if time.Since(last) >= idle+round {
				return "idle"
			}
		case c.abortReason() != "":
			return "error"
		case errors.Is(err, syscall.ECONNRESET):
			return "rst"
		case errors.Is(err, syscall.EPIPE):
			return "error"
		default:
			return "error"
		}
	}
}
