package proxy

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/clientlimit"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// UDP listeners (design note section 4.7). Each UDP listening socket is
// served by one loop, chosen by its bind key, so its flows need no lock. A
// flow is one client address and port: it gets its own connected socket to
// one server, chosen and accounted like a TCP connection (balancing,
// max_connections, listener and global limits, per-client limits), and ends
// after timeouts.udp without datagrams in either direction, on revocation
// or on drain. Datagrams are never queued: when a flow cannot be created
// (denied, limits, no server) or a socket is full, the datagram is dropped,
// as the network would.
//
// Flows count as connections in metrics and connection events: one
// proxy_conn event per flow, when it ends.

// udpBufSize holds the largest UDP payload plus a PROXY v2 header.
const udpBufSize = 65536 + 64

// udpBudget bounds the datagrams one socket handles per wakeup. UDP
// sockets are level-triggered, so the rest are handled in the next turn.
const udpBudget = 64

// udpSweepInterval is how often a loop looks for idle flows.
const udpSweepInterval = time.Second

// udpListen is a UDP listening socket served by its loop.
type udpListen struct {
	s      *socket
	l      *evLoop
	tok    uint64
	v6     bool // an AF_INET6 socket: replies to IPv4 clients use mapped addresses
	local  netip.AddrPort
	flows  map[netip.AddrPort]*udpFlow
	closed bool // removed: no longer read; the descriptor closes with the last flow
}

// udpFlow is one client's flow through a UDP listener.
type udpFlow struct {
	u      *udpListen
	fd     int
	tok    uint64
	client netip.AddrPort
	name   string
	snap   *snapshot
	pol    *policy
	ll     *limiter
	ct     *clientlimit.Table // per-client table to release (tracked only)
	dial   backend.Dialing
	hdr    []byte // PROXY v2 header for every datagram, if any
	last   int64
	idle   time.Duration
	start  time.Time
	in     int64
	out    int64
	ev     connEvent
	c      *conn
	done   bool
}

// addUDP makes the loop chosen for s serve it.
func (e *evEngine) addUDP(s *socket) error {
	if err := e.start(); err != nil {
		return err
	}
	l := e.loops[int(fnv32(s.key)%uint32(len(e.loops)))]
	l.post(func() { l.addUDP(s) })
	return nil
}

func fnv32(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint32(s[i])) * 16777619
	}
	return h
}

func (l *evLoop) addUDP(s *socket) {
	if l.udps == nil {
		l.udps, l.udpLs = map[*socket]*udpListen{}, map[*udpListen]struct{}{}
	}
	if _, ok := l.udps[s]; ok {
		return
	}
	u := &udpListen{s: s, l: l, flows: map[netip.AddrPort]*udpFlow{}}
	if sa, err := syscall.Getsockname(s.fd); err == nil {
		_, u.v6 = sa.(*syscall.SockaddrInet6)
		u.local = sockaddrAddrPort(sa)
	}
	tok, err := l.register(s.fd, syscall.EPOLLIN, u)
	if err != nil {
		l.e.log.Error("proxy event loop: cannot watch UDP listener", "listener", s.key, "err", err)
		return
	}
	u.tok = tok
	l.udps[s] = u
	l.udpLs[u] = struct{}{}
}

// removeUDP stops every loop reading s and returns once none reads it. It
// reports false when no loop had s (the caller then closes it).
func (e *evEngine) removeUDP(s *socket) bool {
	var wg sync.WaitGroup
	var found atomic.Bool
	for _, l := range e.loops {
		wg.Add(1)
		if !l.post(func() {
			if l.removeUDP(s) {
				found.Store(true)
			}
			wg.Done()
		}) {
			wg.Done()
		}
	}
	wg.Wait()
	return found.Load()
}

// removeUDP stops reading s. Its flows continue until they end (a binary
// upgrade's old process keeps answering them); the descriptor is closed
// with the last one, so removeListener must not close it.
func (l *evLoop) removeUDP(s *socket) bool {
	u := l.udps[s]
	if u == nil {
		return false
	}
	delete(l.udps, s)
	_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, s.fd, nil)
	delete(l.ents, u.tok)
	u.closed = true
	if len(u.flows) == 0 {
		delete(l.udpLs, u)
		syscall.Close(s.fd)
	}
	return true
}

// readUDP handles datagrams from clients.
func (l *evLoop) readUDP(u *udpListen) {
	buf := l.udpBuf()
	for i := 0; i < udpBudget && !u.closed; i++ {
		n, src, err := l.recvfrom(u.s.fd, buf[64:])
		if err != nil {
			return // EAGAIN, or an error the next datagram will not have
		}
		f := u.flows[src]
		if f == nil {
			if f = l.newFlow(u, src); f == nil {
				continue
			}
		}
		f.send(buf, 64, n)
	}
}

func (l *evLoop) udpBuf() []byte {
	if l.ubuf == nil {
		l.ubuf = make([]byte, udpBufSize)
	}
	return l.ubuf
}

// newFlow admits a new client of u, or drops its datagram (nil).
func (l *evLoop) newFlow(u *udpListen, src netip.AddrPort) *udpFlow {
	p := l.p
	snap := p.snap.Load()
	name, ok := snap.byBind[u.s.key]
	if !ok {
		return nil
	}
	pol := snap.policies[name]
	now := p.o.Now()
	client := src.Addr()
	f := &udpFlow{u: u, fd: -1, client: src, name: name, snap: snap, pol: pol, start: l.now}
	f.ev = connEvent{listener: name, peer: src, client: src, header: "none", start: l.now}
	st := p.stateOf(pol, now)
	verdict, reason := pol.admit(client, st, now)
	f.ev.reason = reason
	if verdict != VerdictAllow {
		f.ev.verdict = verdict
		p.logConnTo(&f.ev, snap.cfg, l.e.log)
		return nil
	}
	f.ll = p.listenerLimiter(name, pol.l.MaxConnections)
	if !f.ll.tryAcquire() {
		p.m.LimitReached(name, "listener")
		p.limitEvent(name, "listener", l.e.log)
		return nil
	}
	if !p.global.tryAcquire() {
		f.ll.release()
		p.m.LimitReached(name, "global")
		p.limitEvent(name, "global", l.e.log)
		return nil
	}
	if ct := p.clientTable(name, pol.l.PerClient); ct != nil {
		res, tracked := ct.Acquire(client, l.now.UnixNano())
		if res != clientlimit.OK {
			f.ll.release()
			p.global.release()
			f.ev.verdict, f.ev.reason = VerdictLimited, perClientReason(res)
			p.logConnTo(&f.ev, snap.cfg, l.e.log)
			return nil
		}
		if tracked {
			f.ct = ct
		}
	}
	p.wg.Add(1)
	if !f.connect() {
		return nil
	}
	f.idle = snap.cfg.Proxy.Timeouts.UDP.Or(handoff.DefaultUDPTimeout)
	f.last = l.now.UnixNano()
	f.c = &conn{id: p.nextID.Add(1), listener: name, client: client, uf: f}
	p.conns.add(f.c)
	f.ev.verdict = VerdictAllow
	u.flows[src] = f
	l.udpFlows++
	// A config swap or state change since the decision could have missed
	// this flow: re-check against what is current now (as for TCP).
	if cur := p.snap.Load(); cur != snap || p.stateOf(pol, p.o.Now()) != st {
		if np := cur.policies[name]; np == nil || !np.keeps(client, p.stateOf(np, p.o.Now()), p.o.Now()) {
			f.c.setReason(closeRevoked)
			f.finish()
			return nil
		}
	}
	return f
}

func perClientReason(r clientlimit.Result) string {
	if r == clientlimit.TooFast {
		return "per_client_rate"
	}
	return "per_client_connections"
}

// connect opens the flow's socket to a server. On failure it logs the
// flow and releases what newFlow took.
func (f *udpFlow) connect() bool {
	l, p := f.u.l, f.u.l.p
	be := f.pol.l.Backend
	ad, ok := p.o.Connector.(asyncDialer)
	if !ok || !ad.dialing(&f.dial, be, f.client.Addr()) {
		f.fail(VerdictNoServer, "the connector cannot dial UDP")
		return false
	}
	for {
		ap, _, r := f.dial.Next()
		if r != backend.PickOK {
			if r == backend.PickFull {
				f.dial.Cancel()
				f.fail(VerdictNoServer, "servers_full")
			} else {
				f.fail(VerdictNoServer, "")
			}
			return false
		}
		fd, err := rawSocketType(socketFamily(ap.Addr()), syscall.SOCK_DGRAM)
		if err == nil {
			if err = l.connect(fd, ap); err != nil {
				syscall.Close(fd)
			}
		}
		if err != nil {
			f.dial.Failed("", err)
			continue
		}
		tok, err := l.register(fd, syscall.EPOLLIN, f)
		if err != nil {
			syscall.Close(fd)
			f.dial.Failed("", err)
			continue
		}
		f.fd, f.tok = fd, tok
		f.ev.up = upstream(f.dial.Connected())
		if p.snap.Load().backends[be].SendProxyV2 {
			f.hdr, _ = proxyproto.AppendV2UDP(nil, f.client, f.u.local)
		}
		return true
	}
}

func socketFamily(a netip.Addr) int {
	if a.Is4() {
		return syscall.AF_INET
	}
	return syscall.AF_INET6
}

// fail ends a flow that never opened.
func (f *udpFlow) fail(verdict, reason string) {
	p := f.u.l.p
	f.ev.verdict, f.ev.reason = verdict, reason
	f.ev.up = upstream(f.dial.Info())
	p.logConnTo(&f.ev, f.snap.cfg, f.u.l.e.log)
	f.dial.Release()
	f.releaseSlots()
}

func (f *udpFlow) releaseSlots() {
	p := f.u.l.p
	if f.ct != nil {
		f.ct.Release(f.client.Addr())
		f.ct = nil
	}
	f.ll.release()
	p.global.release()
	p.wg.Done()
}

// send forwards the datagram buf[off:off+n] to the server, with the PROXY
// header in front (buf has room for it before off).
func (f *udpFlow) send(buf []byte, off, n int) {
	b := buf[off : off+n]
	if len(f.hdr) > 0 {
		start := off - len(f.hdr)
		copy(buf[start:off], f.hdr)
		b = buf[start : off+n]
	}
	if _, err := rawWrite(f.fd, b); err != nil {
		if err == syscall.ECONNREFUSED {
			// The server's port is closed (ICMP): end the flow, so the
			// client's next datagram picks a server again.
			f.end(closeServerRst)
		}
		return // EAGAIN and others: dropped, as by the network
	}
	f.in += int64(n)
	f.last = f.u.l.now.UnixNano()
}

// readServer forwards datagrams from the server to the client.
func (f *udpFlow) readServer() {
	l := f.u.l
	buf := l.udpBuf()
	for i := 0; i < udpBudget && !f.done; i++ {
		n, err := rawRead(f.fd, buf)
		if err != nil {
			if err == syscall.ECONNREFUSED {
				f.end(closeServerRst)
			}
			return
		}
		if err := l.sendto(f.u.s.fd, buf[:n], f.client, f.u.v6); err != nil {
			continue // dropped
		}
		f.out += int64(n)
		f.last = l.now.UnixNano()
	}
}

// end closes the flow with reason.
func (f *udpFlow) end(reason string) {
	if f.c != nil {
		f.c.setReason(reason)
	}
	f.finish()
}

// kill is conn.abort's work on the flow's loop.
func (f *udpFlow) kill(c *conn) {
	if f.done || f.c != c {
		return
	}
	f.finish()
}

func (f *udpFlow) finish() {
	if f.done {
		return
	}
	f.done = true
	l, p, u := f.u.l, f.u.l.p, f.u
	delete(l.ents, f.tok)
	syscall.Close(f.fd)
	f.fd = -1
	if u.flows[f.client] == f {
		delete(u.flows, f.client)
		l.udpFlows--
	}
	f.dial.Release()
	p.conns.remove(f.c)
	reason := f.c.abortReason()
	if reason == "" {
		reason = closeIdle
	}
	f.ev.in, f.ev.out, f.ev.close = f.in, f.out, reason
	p.m.Closed(f.name, f.in, f.out, time.Since(f.start))
	p.logConnTo(&f.ev, f.snap.cfg, l.e.log)
	f.releaseSlots()
	if u.closed && len(u.flows) == 0 {
		delete(l.udpLs, u)
		syscall.Close(u.s.fd)
	}
}

// sweepUDP ends idle flows. It runs at most every udpSweepInterval.
func (l *evLoop) sweepUDP() {
	if l.udpFlows == 0 || l.now.Sub(l.udpSwept) < udpSweepInterval {
		return
	}
	l.udpSwept = l.now
	now := l.now.UnixNano()
	for u := range l.udpLs {
		for _, f := range u.flows {
			if now-f.last >= int64(f.idle) {
				f.end(closeIdle)
			}
		}
	}
}

var errUnsupported = errors.New("unsupported address")

// recvfrom reads one datagram and its source.
func (l *evLoop) recvfrom(fd int, p []byte) (int, netip.AddrPort, error) {
	alen := uint32(syscall.SizeofSockaddrAny)
	r, _, e := syscall.RawSyscall6(syscall.SYS_RECVFROM, uintptr(fd), uintptr(unsafe.Pointer(unsafe.SliceData(p))),
		uintptr(len(p)), 0, uintptr(unsafe.Pointer(&l.rsa)), uintptr(unsafe.Pointer(&alen)))
	if e != 0 {
		return 0, netip.AddrPort{}, e
	}
	ap := rawAddrPort(&l.rsa)
	if !ap.IsValid() {
		return 0, ap, errUnsupported
	}
	return int(r), ap, nil
}

// sendto sends p to ap from fd; v6 sockets take IPv4 addresses mapped.
func (l *evLoop) sendto(fd int, p []byte, ap netip.AddrPort, v6 bool) error {
	var ptr unsafe.Pointer
	var n uintptr
	port := ap.Port()
	if a := ap.Addr(); a.Is4() && !v6 {
		l.csa4 = syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: a.As4()}
		pb := (*[2]byte)(unsafe.Pointer(&l.csa4.Port))
		pb[0], pb[1] = byte(port>>8), byte(port)
		ptr, n = unsafe.Pointer(&l.csa4), syscall.SizeofSockaddrInet4
	} else {
		l.csa6 = syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Addr: a.As16()}
		pb := (*[2]byte)(unsafe.Pointer(&l.csa6.Port))
		pb[0], pb[1] = byte(port>>8), byte(port)
		ptr, n = unsafe.Pointer(&l.csa6), syscall.SizeofSockaddrInet6
	}
	_, _, e := syscall.RawSyscall6(syscall.SYS_SENDTO, uintptr(fd), uintptr(unsafe.Pointer(unsafe.SliceData(p))),
		uintptr(len(p)), 0, uintptr(ptr), n)
	if e != 0 {
		return e
	}
	return nil
}

func rawSocketType(family, typ int) (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_SOCKET, uintptr(family),
		uintptr(typ|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC), 0)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}
