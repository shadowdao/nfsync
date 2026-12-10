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
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
	"github.com/shadowdao/nfsync/internal/proxy/clientlimit"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
	"github.com/shadowdao/nfsync/internal/proxy/tlshello"
)

// The event-loop engine (design note section 4.6). One loop per CPU, each
// a goroutine locked to its thread, owns an epoll instance and serves every
// connection it accepted from start to end: PROXY header, admission,
// nonblocking connect with retries, copy, half-close, idle timeout and
// close. Listening sockets are registered in every loop with
// EPOLLEXCLUSIVE, so one loop wakes per arrival. No goroutine is created
// and no goroutine parks per connection: the goroutine engine's scheduler
// and poller work per connection was what kept it at about two thirds of
// HAProxy's connection rate (section 8.4).
//
// Other goroutines (revocation, drain, config changes, limiter releases)
// reach a loop through its inbox, which an eventfd signals. Sockets owned
// by a loop are closed only on that loop, so a descriptor number is never
// reused while an event for it may still be pending.
//
// Internal setting for tests and comparisons: NFSYNC_PROXY_ENGINE=goroutine
// selects the goroutine engine (accept.go, conn.go, copy.go), which also
// serves listeners whose sockets expose no descriptor.

const (
	engineEvloop    = "evloop"
	engineGoroutine = "goroutine"
)

var proxyEngine = func() string {
	if os.Getenv("NFSYNC_PROXY_ENGINE") == engineGoroutine || copyEngine == engineSplice {
		return engineGoroutine
	}
	return engineEvloop
}()

const (
	epollET        = 1 << 31
	epollExclusive = 1 << 28
	// acceptBatch bounds the connections one wakeup accepts, and
	// copyBudget the reads one turn of a connection makes, so that no
	// socket starves the others of a loop.
	acceptBatch = 64
	copyBudget  = 16
	// tokEventfd is the token of the loop's eventfd.
	tokEventfd = 0
)

// asyncDialer is a Connector whose connect attempts a loop can make itself
// (managerConnector over a Manager that dials real sockets).
type asyncDialer interface {
	// dialing starts d; false if the loop cannot dial for this connector.
	dialing(d *backend.Dialing, backend string, client netip.Addr) bool
}

func (m managerConnector) dialing(d *backend.Dialing, be string, client netip.Addr) bool {
	if !m.Manager.Dials() {
		return false
	}
	m.Manager.Begin(d, be, client)
	return true
}

// evEngine is the set of loops of a Proxy.
type evEngine struct {
	p     *Proxy
	loops []*evLoop
	wg    sync.WaitGroup
	// log is what loops log through: its handler queues records for
	// logWriter, so that a slow log destination never blocks a loop.
	log     *slog.Logger
	logq    chan queuedRecord
	logDone chan struct{}
}

type queuedRecord struct {
	h slog.Handler
	r slog.Record
}

// queueHandler hands records to the engine's log writer without blocking;
// when the queue is full they are dropped and counted (proxy_suppressed,
// log_queue_full).
type queueHandler struct {
	e *evEngine
	h slog.Handler
}

func (q queueHandler) Enabled(ctx context.Context, l slog.Level) bool { return q.h.Enabled(ctx, l) }
func (q queueHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return queueHandler{q.e, q.h.WithAttrs(as)}
}
func (q queueHandler) WithGroup(g string) slog.Handler { return queueHandler{q.e, q.h.WithGroup(g)} }
func (q queueHandler) Handle(_ context.Context, r slog.Record) error {
	select {
	case q.e.logq <- queuedRecord{q.h, r.Clone()}:
	default:
		q.e.p.logs.dropped()
	}
	return nil
}

// logQueueLen bounds the connection events waiting for the log writer;
// more are dropped and counted (proxy_suppressed, reason log_queue_full).
const logQueueLen = 4096

func (e *evEngine) logWriter() {
	defer close(e.logDone)
	for q := range e.logq {
		_ = q.h.Handle(context.Background(), q.r)
	}
}

func (e *evEngine) start() error {
	if e.loops != nil {
		return nil
	}
	n := runtime.GOMAXPROCS(0)
	if v, err := strconv.Atoi(os.Getenv("NFSYNC_PROXY_LOOPS")); err == nil && v > 0 {
		n = v // internal setting for the load tests
	}
	for i := 0; i < n; i++ {
		l, err := newLoop(e)
		if err != nil {
			for _, l := range e.loops {
				l.closeFDs()
			}
			e.loops = nil
			return err
		}
		e.loops = append(e.loops, l)
	}
	e.logq, e.logDone = make(chan queuedRecord, logQueueLen), make(chan struct{})
	e.log = slog.New(queueHandler{e, e.p.log.Handler()})
	go e.logWriter()
	for _, l := range e.loops {
		e.wg.Add(1)
		go l.run(&e.wg)
	}
	return nil
}

// stop ends the loops once no connection is left (after Shutdown).
func (e *evEngine) stop() {
	if e.loops == nil {
		return
	}
	for _, l := range e.loops {
		l.post(func() { l.stopping = true })
	}
	e.wg.Wait()
	for _, l := range e.loops {
		l.closeFDs()
	}
	e.loops = nil
	close(e.logq)
	<-e.logDone
}

// addListener makes every loop accept from s.
func (e *evEngine) addListener(s *socket) error {
	if err := e.start(); err != nil {
		return err
	}
	for _, l := range e.loops {
		l.post(func() { l.addListener(s) })
	}
	return nil
}

// removeListener stops every loop accepting from s and returns once none
// can touch its descriptor any more.
func (e *evEngine) removeListener(s *socket) {
	var wg sync.WaitGroup
	for _, l := range e.loops {
		wg.Add(1)
		if !l.post(func() { l.removeListener(s); wg.Done() }) {
			wg.Done()
		}
	}
	wg.Wait()
}

// takeFD returns a nonblocking duplicate of x's descriptor and closes x,
// which takes the socket out of the runtime's poller (a listener would
// otherwise wake it on every arrival). ok is false when x has no
// descriptor; x then stays open.
func takeFD(x io.Closer) (fd int, ok bool) {
	sc, isConn := x.(syscall.Conn)
	if !isConn {
		return -1, false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return -1, false
	}
	fd = -1
	if cerr := rc.Control(func(f uintptr) {
		nfd, _, e := syscall.Syscall(syscall.SYS_FCNTL, f, syscall.F_DUPFD_CLOEXEC, 0)
		if e == 0 {
			fd = int(nfd)
		}
	}); cerr != nil || fd < 0 {
		return -1, false
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return -1, false
	}
	_ = x.Close()
	return fd, true
}

// evListen is a listening socket as registered in one loop.
type evListen struct {
	s      *socket
	tok    uint64
	paused bool // taken out of the epoll set (limit reached, accept error)
	closed bool
	// backoff after accept errors (EMFILE and similar).
	backoff time.Duration
	retry   int64 // unix nanos of the resume after an error; 0 none
}

// evLoop is one event loop.
type evLoop struct {
	p        *Proxy
	e        *evEngine
	ep, efd  int
	ents     map[uint64]any // token -> *evListen | *loopSide
	listens  map[*socket]*evListen
	nextTok  uint64
	timers   timerHeap   // connections with a deadline, by deadline
	retries  []*evListen // listeners paused after an accept error
	again    []*loopConn // connections whose turn ended before EAGAIN
	free     []*loopConn // finished connections for reuse
	rsa      syscall.RawSockaddrAny
	csa4     syscall.RawSockaddrInet4
	csa6     syscall.RawSockaddrInet6
	buf      []byte
	now      time.Time
	stopping bool
	gen      uint64
	hellos   [][]byte // free ClientHello buffers
	sni      [tlshello.MaxNameLen]byte

	// UDP listeners served by this loop (evudp.go).
	udps     map[*socket]*udpListen
	udpLs    map[*udpListen]struct{} // also removed ones with flows left
	udpFlows int
	udpSwept time.Time
	ubuf     []byte

	mu      sync.Mutex
	inbox   []func()
	spare   []func()
	stopped bool
}

func newLoop(e *evEngine) (*evLoop, error) {
	p := e.p
	ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("epoll_create1: %w", err)
	}
	efd, _, errno := syscall.Syscall(syscall.SYS_EVENTFD2, 0, syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errno != 0 {
		syscall.Close(ep)
		return nil, fmt.Errorf("eventfd2: %w", errno)
	}
	l := &evLoop{p: p, e: e, ep: ep, efd: int(efd), ents: map[uint64]any{}, listens: map[*socket]*evListen{},
		nextTok: tokEventfd + 1, buf: make([]byte, copyBufSize)}
	ev := syscall.EpollEvent{Events: syscall.EPOLLIN}
	setTok(&ev, tokEventfd)
	if err := syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, l.efd, &ev); err != nil {
		l.closeFDs()
		return nil, fmt.Errorf("epoll_ctl eventfd: %w", err)
	}
	return l, nil
}

func (l *evLoop) closeFDs() {
	syscall.Close(l.efd)
	syscall.Close(l.ep)
}

// The epoll data field carries a 64-bit token in Fd and Pad.
func setTok(ev *syscall.EpollEvent, tok uint64) {
	ev.Fd = int32(uint32(tok))
	ev.Pad = int32(uint32(tok >> 32))
}

func getTok(ev *syscall.EpollEvent) uint64 {
	return uint64(uint32(ev.Fd)) | uint64(uint32(ev.Pad))<<32
}

// post runs f on the loop. It reports false if the loop has stopped.
func (l *evLoop) post(f func()) bool {
	l.mu.Lock()
	if l.stopped {
		l.mu.Unlock()
		return false
	}
	wake := len(l.inbox) == 0
	l.inbox = append(l.inbox, f)
	l.mu.Unlock()
	if wake {
		one := uint64(1)
		_, _, _ = syscall.Syscall(syscall.SYS_WRITE, uintptr(l.efd), uintptr(unsafe.Pointer(&one)), 8)
	}
	return true
}

func (l *evLoop) register(fd int, events uint32, ent any) (uint64, error) {
	tok := l.nextTok
	l.nextTok++
	ev := syscall.EpollEvent{Events: events}
	setTok(&ev, tok)
	if err := syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_ADD, fd, &ev); err != nil {
		return 0, err
	}
	l.ents[tok] = ent
	return tok, nil
}

func (l *evLoop) run(wg *sync.WaitGroup) {
	defer wg.Done()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	events := make([]syscall.EpollEvent, 256)
	for {
		timeout := -1
		if len(l.again) > 0 {
			timeout = 0
		} else if next := l.nextDeadline(); next != 0 {
			d := time.Until(time.Unix(0, next))
			timeout = max(0, int((d+time.Millisecond-1)/time.Millisecond))
		}
		if l.udpFlows > 0 && (timeout < 0 || timeout > int(udpSweepInterval/time.Millisecond)) {
			timeout = int(udpSweepInterval / time.Millisecond)
		}
		// Poll first without telling the scheduler (a raw syscall that
		// cannot block): under load there is usually something ready, and a
		// blocking syscall lets sysmon take the loop's P and hand it on,
		// which costs futex wakeups and delays the loop when it returns
		// (section 4.6). Only an empty poll blocks.
		n, err := epollPoll(l.ep, events)
		if n == 0 && err == nil && timeout != 0 {
			n, err = syscall.EpollWait(l.ep, events, timeout)
		}
		if err != nil && err != syscall.EINTR {
			l.e.log.Error("proxy event loop: epoll_wait failed", "err", err)
			time.Sleep(10 * time.Millisecond)
		}
		l.now = time.Now()
		for i := 0; i < n; i++ {
			l.dispatch(getTok(&events[i]), events[i].Events)
		}
		if len(l.again) > 0 {
			again := l.again
			l.again = nil
			for _, ec := range again {
				ec.queued = false
				l.safely(ec, ec.pumpAll)
			}
		}
		l.runTimers()
		l.sweepUDP()
		if l.stopping {
			l.mu.Lock()
			l.stopped = true
			l.mu.Unlock()
			return
		}
	}
}

// safely runs f for ec, turning a panic into the end of that connection.
func (l *evLoop) safely(ec *loopConn, f func()) {
	defer func() {
		if r := recover(); r != nil {
			l.p.m.Panic()
			l.e.log.Error("proxy connection handler panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			if ec != nil {
				func() {
					defer func() { _ = recover() }()
					if ec.c != nil {
						ec.c.setReason(closeError)
					}
					ec.finish()
				}()
			}
		}
	}()
	f()
}

func (l *evLoop) dispatch(tok uint64, events uint32) {
	if tok == tokEventfd {
		var b [8]byte
		_, _ = syscall.Read(l.efd, b[:])
		l.runInbox()
		return
	}
	switch x := l.ents[tok].(type) {
	case *evListen:
		l.safely(nil, func() { l.accept(x) })
	case *loopSide:
		ec := x.ec
		if ec.state == stClosed {
			return
		}
		if events&(syscall.EPOLLIN|syscall.EPOLLRDHUP|syscall.EPOLLHUP|syscall.EPOLLERR) != 0 {
			x.readable = true
		}
		if events&(syscall.EPOLLOUT|syscall.EPOLLHUP|syscall.EPOLLERR) != 0 {
			x.writable = true
		}
		l.safely(ec, func() { ec.step(x) })
	case *udpListen:
		l.safely(nil, func() { l.readUDP(x) })
	case *udpFlow:
		l.safely(nil, func() { x.readServer() })
	}
}

func (l *evLoop) runInbox() {
	l.mu.Lock()
	fs := l.inbox
	l.inbox = l.spare[:0]
	l.mu.Unlock()
	for i, f := range fs {
		l.safely(nil, f)
		fs[i] = nil
	}
	l.mu.Lock()
	l.spare = fs[:0]
	l.mu.Unlock()
}

func (l *evLoop) addListener(s *socket) {
	if _, ok := l.listens[s]; ok {
		return
	}
	el := &evListen{s: s}
	l.listens[s] = el
	l.resume(el)
}

func (l *evLoop) removeListener(s *socket) {
	el := l.listens[s]
	if el == nil {
		return
	}
	delete(l.listens, s)
	el.closed = true
	if !el.paused {
		_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, s.fd, nil)
		delete(l.ents, el.tok)
	}
}

// pause takes el out of the epoll set: the listener is level-triggered,
// so a loop that does not accept must not keep watching it.
func (l *evLoop) pause(el *evListen) {
	if el.paused || el.closed {
		return
	}
	el.paused = true
	_ = syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_DEL, el.s.fd, nil)
	delete(l.ents, el.tok)
}

func (l *evLoop) resume(el *evListen) {
	if el.closed || (el.tok != 0 && !el.paused) {
		return
	}
	tok, err := l.register(el.s.fd, syscall.EPOLLIN|epollExclusive, el)
	if err != nil {
		l.e.log.Error("proxy event loop: cannot watch listener", "listener", el.s.key, "err", err)
		el.paused = true
		return
	}
	el.tok, el.paused = tok, false
}

// waitSlot pauses el until lim has a free slot.
func (l *evLoop) waitSlot(el *evListen, lim *limiter, name, scope string) {
	l.p.m.LimitReached(name, scope)
	l.p.limitEvent(name, scope, l.e.log)
	l.pause(el)
	lim.notify(func() { l.post(func() { l.resume(el) }) })
}

// accept accepts up to acceptBatch connections from el. Limits are taken
// before accept, as in the goroutine engine: at the limit, connections
// wait in the kernel's accept queue (section 2.8).
func (l *evLoop) accept(el *evListen) {
	p := l.p
	s := el.s
	for i := 0; i < acceptBatch && !el.paused && !el.closed; i++ {
		snap := p.snap.Load()
		name, ok := snap.byBind[s.key]
		if !ok {
			// Removed in a newer generation; Apply closes the socket.
			nfd, _, err := l.accept4(s.fd)
			if err != nil {
				return
			}
			syscall.Close(nfd)
			continue
		}
		pol := snap.policies[name]
		ll := p.listenerLimiter(name, pol.l.MaxConnections)
		if !ll.tryAcquire() {
			l.waitSlot(el, ll, name, "listener")
			return
		}
		if !p.global.tryAcquire() {
			ll.release()
			l.waitSlot(el, p.global, name, "global")
			return
		}
		nfd, sa, err := l.accept4(s.fd)
		if err != nil {
			ll.release()
			p.global.release()
			switch err {
			case syscall.EAGAIN, syscall.EINTR, syscall.ECONNABORTED:
				if err == syscall.EAGAIN {
					el.backoff = 0
					return
				}
				continue
			}
			// EMFILE and similar: back off like the goroutine engine.
			if el.backoff == 0 {
				el.backoff = 5 * time.Millisecond
			} else if el.backoff *= 2; el.backoff > time.Second {
				el.backoff = time.Second
			}
			l.e.log.Warn("proxy accept error", "listener", name, "err", err, "retry_in", el.backoff)
			l.pause(el)
			el.retry = l.now.Add(el.backoff).UnixNano()
			l.retries = append(l.retries, el)
			return
		}
		el.backoff = 0
		p.wg.Add(1)
		ec := l.newConn()
		ec.p, ec.s, ec.name, ec.snap, ec.pol, ec.ll, ec.start = p, s, name, snap, pol, ll, l.now
		ec.cl = loopSide{fd: nfd, ec: ec, name: "client"}
		ec.sv = loopSide{fd: -1, ec: ec, name: "server"}
		ec.cl.peer, ec.sv.peer = &ec.sv, &ec.cl
		ec.peerAddr = sa
		l.safely(ec, ec.begin)
	}
}

func sockaddrAddrPort(sa syscall.Sockaddr) netip.AddrPort {
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *syscall.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
	}
	return netip.AddrPort{}
}

// Connection states of the event-loop engine.
const (
	stHeader = iota
	stHello  // reading the TLS ClientHello for routes
	stQueued // waiting in the backend's queue for a server slot
	stConnecting
	stOpen
	stClosed
)

// loopSide is one socket of a proxied connection.
type loopSide struct {
	fd       int
	tok      uint64
	ec       *loopConn
	peer     *loopSide
	name     string // "client" or "server"
	readable bool   // an arrival was signalled and no read has hit EAGAIN since
	writable bool
	pend     []byte // read from peer, not yet written to this side
	eof      bool   // EOF read from this side
	shut     bool   // SHUT_WR sent to this side
}

// loopConn is a connection of the event-loop engine, owned by its loop.
type loopConn struct {
	l        *evLoop
	p        *Proxy
	s        *socket
	name     string
	snap     *snapshot
	pol      *policy
	ll       *limiter
	start    time.Time
	state    int
	cl, sv   loopSide
	peerAddr netip.AddrPort
	ev       connEvent
	c        *conn // registered while open

	hbuf     []byte // PROXY header being read
	hdr      []byte // PROXY header for the server
	hello    []byte // bytes read for routing (ClientHello), from l.hellos; sent after hdr
	hdrSent  int    // of hdr then hello
	ct       *clientlimit.Table
	gen      uint64 // distinguishes uses of a reused loopConn
	queuedAt int64  // when it first queued (unix nanos), 0 never
	dst      netip.AddrPort
	client   netip.Addr
	admitAt  time.Time // when admit decided, and the listener's state then
	admitSt  string
	dial     *backend.Dialing // &dialBuf while the loop dials
	dialBuf  backend.Dialing
	release  func() // of a connection made by Connector.Connect
	deadline int64  // header or connect attempt deadline (unix nanos)
	idle     time.Duration
	last     int64 // last activity (unix nanos)
	in, out  int64
	first    string // side of the first direction to finish

	sched  int64 // when its timer fires (while hidx >= 0)
	hidx   int   // index in l.timers, -1 if none
	queued bool  // in l.again
}

func (ec *loopConn) step(side *loopSide) {
	switch ec.state {
	case stHeader:
		if side == &ec.cl && ec.cl.readable {
			ec.readHeader()
		}
	case stHello:
		if side == &ec.cl && ec.cl.readable {
			ec.readHello()
		}
	case stConnecting:
		if side == &ec.sv && ec.sv.writable {
			ec.connectDone()
		}
	case stOpen:
		ec.pumpAll()
	}
}

// begin starts a just-accepted connection.
func (ec *loopConn) begin() {
	tok, err := ec.l.register(ec.cl.fd, syscall.EPOLLIN|syscall.EPOLLOUT|syscall.EPOLLRDHUP|epollET, &ec.cl)
	if err != nil {
		syscall.Close(ec.cl.fd)
		ec.cl.fd = -1
		ec.state = stClosed
		ec.releaseSlots()
		return
	}
	ec.cl.tok = tok
	ec.s.keepAliveFD(ec.cl.fd)
	ec.ev = connEvent{listener: ec.name, peer: ec.peerAddr, client: ec.peerAddr, header: "none", start: ec.start}
	if ec.pol.l.AcceptProxy {
		ec.state = stHeader
		ec.deadline = ec.start.Add(ec.snap.cfg.Proxy.Timeouts.ProxyHeader.D()).UnixNano()
		ec.arm()
		return // the registration reports data already there
	}
	ec.admit()
}

func (ec *loopConn) readHeader() {
	for {
		h, n, err := proxyproto.Parse(ec.hbuf)
		if err == nil {
			ec.ev.header = fmt.Sprintf("v%d", h.Version)
			ec.ev.vpce = h.AWSVPCEndpointID
			if h.Command == proxyproto.CommandProxy {
				ec.ev.client = h.Source
				ec.dst = h.Destination
			} else {
				ec.ev.header = "local"
			}
			ec.hbuf = nil
			ec.admit()
			return
		}
		if !errors.Is(err, proxyproto.ErrNeedMore) {
			ec.headerFailed(proxyproto.ReasonOf(err))
			return
		}
		if len(ec.hbuf)+n > proxyproto.MaxV2HeaderLen {
			ec.headerFailed(proxyproto.ReasonTooLong)
			return
		}
		if ec.hbuf == nil {
			ec.hbuf = make([]byte, 0, proxyproto.MaxV2HeaderLen)
		}
		k, rerr := rawRead(ec.cl.fd, ec.hbuf[len(ec.hbuf):len(ec.hbuf)+n])
		switch {
		case rerr == syscall.EAGAIN:
			ec.cl.readable = false
			return
		case rerr == syscall.EINTR:
			continue
		case rerr != nil || k <= 0:
			ec.headerFailed(proxyproto.ReasonEOF)
			return
		}
		ec.hbuf = ec.hbuf[:len(ec.hbuf)+k]
	}
}

func (ec *loopConn) headerFailed(r proxyproto.Reason) {
	reason := string(r)
	ec.p.m.HeaderError(ec.name, reason)
	ec.ev.verdict, ec.ev.reason = VerdictBadHeader, reason
	ec.p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
	ec.finish()
}

// admit decides the connection and starts connecting.
func (ec *loopConn) admit() {
	p := ec.p
	ec.client = ec.ev.client.Addr()
	now := p.o.Now()
	ec.admitAt, ec.admitSt = now, p.stateOf(ec.pol, now)
	verdict, reason := ec.pol.admit(ec.client, ec.admitSt, now)
	if verdict != VerdictAllow {
		ec.ev.verdict, ec.ev.reason = verdict, reason
		p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
		ec.finish()
		return
	}
	ec.ev.reason = reason // "failed_open" or ""
	if ct := p.clientTable(ec.name, ec.pol.l.PerClient); ct != nil {
		res, tracked := ct.Acquire(ec.client, ec.l.now.UnixNano())
		if res != clientlimit.OK {
			ec.ev.verdict, ec.ev.reason = VerdictLimited, perClientReason(res)
			p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
			ec.finish()
			return
		}
		if tracked {
			ec.ct = ct
		}
	}
	if ec.pol.router != nil {
		ec.state = stHello
		ec.deadline = ec.l.now.Add(ec.snap.cfg.Proxy.Timeouts.ClientHello.Or(handoff.DefaultClientHelloTimeout)).UnixNano()
		ec.arm()
		if ec.cl.readable {
			ec.readHello()
		}
		return
	}
	ec.connectTo(ec.pol.l.Backend)
}

// readHello reads the client's first bytes until they hold a complete TLS
// ClientHello (or are not one), then routes by its server name.
func (ec *loopConn) readHello() {
	if ec.hello == nil {
		ec.hello = ec.l.helloBuf()
	}
	for {
		sni, err := tlshello.ParseScratch(ec.hello, &ec.l.sni)
		if !errors.Is(err, tlshello.ErrIncomplete) {
			// Not TLS, malformed or too long: the default backend, as
			// for a ClientHello without a server name.
			if err != nil {
				sni = nil
			}
			ec.route(sni)
			return
		}
		if len(ec.hello) == cap(ec.hello) {
			ec.route(nil)
			return
		}
		k, rerr := rawRead(ec.cl.fd, ec.hello[len(ec.hello):cap(ec.hello)])
		switch {
		case rerr == syscall.EAGAIN:
			ec.cl.readable = false
			return
		case rerr == syscall.EINTR:
			continue
		case rerr != nil || k <= 0:
			ec.ev.verdict, ec.ev.reason = VerdictBadHeader, "client_hello_eof"
			ec.p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
			ec.finish()
			return
		}
		ec.hello = ec.hello[:len(ec.hello)+k]
	}
}

// route picks the backend for sni (nil: none) and connects.
func (ec *loopConn) route(sni []byte) {
	be := ec.pol.router.Backend(sni)
	if be == "" {
		ec.ev.verdict = VerdictNoRoute
		ec.p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
		ec.finish()
		return
	}
	ec.connectTo(be)
}

// connectTo starts connecting to the named backend.
func (ec *loopConn) connectTo(name string) {
	p := ec.p
	be := ec.snap.backends[name]
	if be.SendProxyV2 {
		if !ec.dst.IsValid() {
			if sa, err := syscall.Getsockname(ec.cl.fd); err == nil {
				ec.dst = sockaddrAddrPort(sa)
			}
		}
		ec.hdr, _ = proxyproto.AppendV2(nil, ec.ev.client, ec.dst)
	}
	ec.state = stConnecting
	if ad, ok := p.o.Connector.(asyncDialer); ok {
		if ad.dialing(&ec.dialBuf, be.Name, ec.client) {
			ec.dial = &ec.dialBuf
			ec.nextAttempt()
			return
		}
	}
	if len(ec.hello) > 0 {
		ec.hdr = append(ec.hdr, ec.hello...)
	}
	ec.connectInGoroutine(be.Name)
}

// connectInGoroutine uses Connector.Connect, for connectors a loop cannot
// dial for (tests). The result comes back through the inbox.
func (ec *loopConn) connectInGoroutine(be string) {
	l, client, hdr := ec.l, ec.client, ec.hdr
	go func() {
		var (
			sconn   net.Conn
			up      Upstream
			release func()
			err     error
		)
		func() {
			defer func() {
				if r := recover(); r != nil {
					ec.p.m.Panic()
					err = fmt.Errorf("connector panicked: %v", r)
				}
			}()
			sconn, up, release, err = ec.p.o.Connector.Connect(context.Background(), be, client, hdr)
		}()
		fd := -1
		if err == nil {
			if tc, ok := sconn.(*net.TCPConn); ok {
				fd, _ = takeFD(tc)
			} else {
				_ = sconn.Close()
				err = errors.New("not a TCP connection")
			}
			if fd < 0 && err == nil {
				err = errors.New("cannot take over the server connection")
			}
			if err != nil && release != nil {
				release()
				release = nil
			}
		}
		l.post(func() {
			if err != nil {
				ec.connectFailed(err)
				return
			}
			ec.release = release
			tok, rerr := l.register(fd, syscall.EPOLLIN|syscall.EPOLLOUT|syscall.EPOLLRDHUP|epollET, &ec.sv)
			if rerr != nil {
				syscall.Close(fd)
				ec.connectFailed(rerr)
				return
			}
			ec.sv.fd, ec.sv.tok = fd, tok
			ec.open(up)
		})
	}()
}

// nextAttempt starts the next connect attempt, or ends the connection when
// none is left.
func (ec *loopConn) nextAttempt() {
	for {
		ap, timeout, r := ec.dial.Next()
		if r == backend.PickFull {
			if ec.queue() {
				return
			}
			continue
		}
		if r != backend.PickOK {
			ec.connectFailed(ec.dial.Err())
			return
		}
		ec.state = stConnecting
		family := syscall.AF_INET6
		if ap.Addr().Is4() {
			family = syscall.AF_INET
		}
		fd, err := rawSocket(family)
		if err != nil {
			ec.dial.Failed("", os.NewSyscallError("socket", err))
			continue
		}
		// Go sets TCP_NODELAY on every TCP connection; so does this engine.
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		if err := ec.l.connect(fd, ap); err != nil && err != syscall.EINPROGRESS && err != syscall.EINTR {
			syscall.Close(fd)
			ec.dial.Failed("", os.NewSyscallError("connect", err))
			continue
		}
		tok, err := ec.l.register(fd, syscall.EPOLLIN|syscall.EPOLLOUT|syscall.EPOLLRDHUP|epollET, &ec.sv)
		if err != nil {
			syscall.Close(fd)
			ec.dial.Failed("", err)
			continue
		}
		ec.sv = loopSide{fd: fd, tok: tok, ec: ec, peer: &ec.cl, name: "server"}
		ec.hdrSent = 0
		ec.deadline = ec.l.now.Add(timeout).UnixNano()
		ec.arm()
		return
	}
}

// queue waits for a server slot. It reports false when a slot came free
// meanwhile (try again at once).
func (ec *loopConn) queue() bool {
	if ec.queuedAt == 0 {
		ec.queuedAt = ec.l.now.UnixNano()
		ec.deadline = ec.l.now.Add(ec.snap.cfg.Proxy.Timeouts.Queue.Or(handoff.DefaultQueueTimeout)).UnixNano()
	}
	l, gen := ec.l, ec.gen
	ec.state = stQueued
	if !ec.dial.Wait(func() {
		l.post(func() {
			if ec.gen == gen && ec.state == stQueued {
				ec.nextAttempt()
			}
		})
	}) {
		return false
	}
	ec.arm()
	return true
}

// connectDone handles the server socket becoming writable while connecting.
func (ec *loopConn) connectDone() {
	if ec.hdrSent == 0 {
		e, err := syscall.GetsockoptInt(ec.sv.fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
		if err == nil && e != 0 {
			ec.attemptFailed("", os.NewSyscallError("connect", syscall.Errno(e)))
			return
		}
	}
	for ec.hdrSent < len(ec.hdr)+len(ec.hello) {
		b := ec.hdr[min(ec.hdrSent, len(ec.hdr)):]
		if ec.hdrSent >= len(ec.hdr) {
			b = ec.hello[ec.hdrSent-len(ec.hdr):]
		}
		n, err := rawWrite(ec.sv.fd, b)
		if err == syscall.EAGAIN {
			ec.sv.writable = false
			return
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			ec.attemptFailed(backend.ReasonHeaderWrite, fmt.Errorf("write PROXY header: %w", err))
			return
		}
		ec.hdrSent += n
	}
	ec.freeHello()
	ec.open(ec.dial.Connected())
}

func (ec *loopConn) attemptFailed(reason string, err error) {
	ec.closeSide(&ec.sv)
	ec.dial.Failed(reason, err)
	ec.nextAttempt()
}

func (ec *loopConn) connectFailed(err error) {
	ec.ev.verdict, ec.ev.reason = VerdictConnectFailed, err.Error()
	if errors.Is(err, ErrNoServer) {
		ec.ev.verdict, ec.ev.reason = VerdictNoServer, ""
		if errors.Is(err, backend.ErrQueueTimeout) {
			ec.ev.reason = "queue_timeout"
		}
	}
	if ec.dial != nil {
		ec.ev.up = upstream(ec.dial.Info())
	}
	ec.p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
	ec.finish()
}

func upstream(s backend.ServerInfo) Upstream {
	return Upstream{Backend: s.Backend, Server: s.Name, Addr: s.Addr, ConnectTime: s.ConnectTime}
}

// open starts copying.
func (ec *loopConn) open(up any) {
	p := ec.p
	switch u := up.(type) {
	case backend.ServerInfo:
		ec.ev.up = upstream(u)
	case Upstream:
		ec.ev.up = u
	}
	ec.state = stOpen
	t := ec.snap.cfg.Proxy.Timeouts
	ec.idle = minPositive(t.Client.D(), t.Server.D())
	ec.last = ec.l.now.UnixNano()
	ec.c = &conn{id: p.nextID.Add(1), listener: ec.name, client: ec.client, ev: ec}
	p.conns.add(ec.c)
	// A config swap or state change between the decision and add() could
	// have missed this connection: re-check against what is current now.
	if cur := p.snap.Load(); cur != ec.snap || p.stateOf(ec.pol, p.o.Now()) != ec.admitSt {
		if np := cur.policies[ec.name]; np == nil || !np.keeps(ec.client, p.stateOf(np, p.o.Now()), p.o.Now()) {
			ec.c.setReason(closeRevoked)
			ec.kill(ec.c)
			return
		}
	}
	ec.ev.verdict = VerdictAllow
	ec.arm()
	ec.pumpAll()
}

func minPositive(a, b time.Duration) time.Duration {
	switch {
	case a <= 0:
		return b
	case b <= 0:
		return a
	}
	return min(a, b)
}

// pumpAll moves what it can in both directions.
func (ec *loopConn) pumpAll() {
	for _, dst := range []*loopSide{&ec.sv, &ec.cl} {
		if ec.state != stOpen {
			return
		}
		ec.flush(dst)
	}
	if ec.state == stOpen {
		ec.pump(&ec.cl, &ec.sv)
	}
	if ec.state == stOpen {
		ec.pump(&ec.sv, &ec.cl)
	}
	if ec.state == stOpen && ec.cl.shut && ec.sv.shut {
		ec.finish() // both directions finished: close reason <first>_fin
	}
}

// flush writes dst's pending bytes, then finishes the direction if its
// source has ended.
func (ec *loopConn) flush(dst *loopSide) {
	for len(dst.pend) > 0 && dst.writable {
		n, err := rawWrite(dst.fd, dst.pend)
		switch {
		case err == syscall.EAGAIN:
			dst.writable = false
			return
		case err == syscall.EINTR:
			continue
		case err != nil:
			ec.fail(dst.peer, "error")
			return
		}
		dst.pend = dst.pend[n:]
		ec.last = ec.l.now.UnixNano()
	}
	if len(dst.pend) == 0 {
		dst.pend = nil
		if dst.peer.eof && !dst.shut {
			ec.shut(dst)
		}
	}
}

// shut half-closes dst after its source ended.
func (ec *loopConn) shut(dst *loopSide) {
	_ = syscall.Shutdown(dst.fd, syscall.SHUT_WR)
	dst.shut = true
	if ec.first == "" {
		ec.first = dst.peer.name
	}
}

// pump copies src→dst until src has nothing more, dst is full or the
// turn's budget is used.
func (ec *loopConn) pump(src, dst *loopSide) {
	buf := ec.l.buf
	for budget := copyBudget; src.readable && !src.eof && len(dst.pend) == 0; budget-- {
		if budget == 0 {
			if !ec.queued {
				ec.queued = true
				ec.l.again = append(ec.l.again, ec)
			}
			return
		}
		k, err := rawRead(src.fd, buf)
		switch {
		case err == syscall.EAGAIN:
			src.readable = false
			return
		case err == syscall.EINTR:
			continue
		case err == syscall.ECONNRESET:
			ec.fail(src, "rst")
			return
		case err != nil:
			ec.fail(src, "error")
			return
		case k == 0:
			src.eof = true
			ec.shut(dst)
			return
		}
		ec.count(src, k)
		ec.last = ec.l.now.UnixNano()
		w := 0
		for w < k && dst.writable {
			n, werr := rawWrite(dst.fd, buf[w:k])
			if werr == syscall.EAGAIN {
				dst.writable = false
				break
			}
			if werr == syscall.EINTR {
				continue
			}
			if werr != nil {
				ec.fail(src, "error")
				return
			}
			w += n
		}
		if w < k {
			dst.pend = append([]byte(nil), buf[w:k]...)
		}
		// Read again even after a short read: a read stops at a FIN and
		// returns the data before it (see copyBuffered).
	}
}

func (ec *loopConn) count(src *loopSide, k int) {
	if src == &ec.cl {
		ec.in += int64(k)
	} else {
		ec.out += int64(k)
	}
}

// fail ends the connection after a failure seen on side (as failFrom).
func (ec *loopConn) fail(side *loopSide, how string) {
	switch how {
	case "rst":
		// Propagate the reset to the other peer.
		setLinger0(side.peer.fd)
		if side == &ec.cl {
			ec.c.setReason(closeClientRst)
		} else {
			ec.c.setReason(closeServerRst)
		}
	case "idle":
		ec.c.setReason(closeIdle)
	default:
		ec.c.setReason(closeError)
	}
	ec.finish()
}

func setLinger0(fd int) {
	if fd >= 0 {
		_ = syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0})
	}
}

// kill ends an open connection aborted by another goroutine (revocation,
// drain) with the reason conn.abort recorded.
func (ec *loopConn) kill(c *conn) {
	if ec.state == stClosed || ec.c != c {
		return // finished, perhaps reused since
	}
	if ec.c.abortReason() == closeRevoked {
		// A client behind a load balancer notices a reset at once.
		setLinger0(ec.cl.fd)
	}
	ec.finish()
}

func (ec *loopConn) closeSide(s *loopSide) {
	if s.fd < 0 {
		return
	}
	delete(ec.l.ents, s.tok)
	syscall.Close(s.fd) // also leaves the epoll set (no other descriptor refers to it)
	s.fd = -1
	s.pend = nil
}

func (ec *loopConn) releaseSlots() {
	ec.ll.release()
	ec.p.global.release()
	ec.p.wg.Done()
}

// finish closes the connection, accounts for it and logs it if it was open.
func (ec *loopConn) finish() {
	if ec.state == stClosed {
		return
	}
	wasOpen := ec.state == stOpen
	ec.state = stClosed
	if ec.hidx >= 0 {
		ec.l.timers.remove(ec)
	}
	ec.closeSide(&ec.cl)
	ec.closeSide(&ec.sv)
	if ec.dial != nil {
		ec.dial.Release()
	}
	if ec.release != nil {
		ec.release()
	}
	ec.freeHello()
	if ec.ct != nil {
		ec.ct.Release(ec.client)
		ec.ct = nil
	}
	if wasOpen {
		ec.p.conns.remove(ec.c)
		reason := ec.c.abortReason()
		if reason == "" {
			reason = ec.first + "_fin"
		}
		ec.ev.in, ec.ev.out, ec.ev.close = ec.in, ec.out, reason
		ec.p.m.Closed(ec.name, ec.in, ec.out, time.Since(ec.start))
		ec.p.logConnTo(&ec.ev, ec.snap.cfg, ec.l.e.log)
	}
	ec.releaseSlots()
	ec.l.freeConn(ec)
}

// maxFreeConns bounds a loop's cache of finished connections for reuse.
const maxFreeConns = 1024

// newConn returns a zeroed connection of the loop, reusing a finished one
// (an allocation per connection kept the garbage collector busy, and its
// work delayed the loops: section 8.4).
func (l *evLoop) newConn() *loopConn {
	var ec *loopConn
	if n := len(l.free); n > 0 {
		ec = l.free[n-1]
		l.free[n-1] = nil
		l.free = l.free[:n-1]
		*ec = loopConn{l: l, hidx: -1}
	} else {
		ec = &loopConn{l: l, hidx: -1}
	}
	l.gen++
	ec.gen = l.gen
	return ec
}

// helloBuf returns an empty buffer of tlshello.MaxLen for a ClientHello.
func (l *evLoop) helloBuf() []byte {
	if n := len(l.hellos); n > 0 {
		b := l.hellos[n-1]
		l.hellos = l.hellos[:n-1]
		return b[:0]
	}
	return make([]byte, 0, tlshello.MaxLen)
}

// freeHello returns ec's ClientHello buffer to the loop.
func (ec *loopConn) freeHello() {
	if ec.hello == nil {
		return
	}
	if len(ec.l.hellos) < maxFreeConns/8 {
		ec.l.hellos = append(ec.l.hellos, ec.hello)
	}
	ec.hello = nil
}

func (l *evLoop) freeConn(ec *loopConn) {
	if len(l.free) < maxFreeConns {
		l.free = append(l.free, ec)
	}
}

// Timers: a heap of deadlines, each checked against the connection's
// current deadline when it fires (activity only moves last, never the heap).

// timerHeap is an indexed binary min-heap of connections by sched: one
// entry per connection, moved when its deadline comes closer and removed
// when it finishes, so the heap holds only live connections.
type timerHeap []*loopConn

func (h timerHeap) swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].hidx, h[j].hidx = i, j
}

func (h timerHeap) up(i int) {
	for i > 0 {
		parent := (i - 1) / 2
		if h[parent].sched <= h[i].sched {
			break
		}
		h.swap(parent, i)
		i = parent
	}
}

func (h timerHeap) down(i int) {
	for {
		l, r, m := 2*i+1, 2*i+2, i
		if l < len(h) && h[l].sched < h[m].sched {
			m = l
		}
		if r < len(h) && h[r].sched < h[m].sched {
			m = r
		}
		if m == i {
			return
		}
		h.swap(i, m)
		i = m
	}
}

func (h *timerHeap) push(ec *loopConn) {
	ec.hidx = len(*h)
	*h = append(*h, ec)
	h.up(ec.hidx)
}

// remove takes ec out of the heap.
func (h *timerHeap) remove(ec *loopConn) {
	i, last := ec.hidx, len(*h)-1
	if i != last {
		h.swap(i, last)
	}
	(*h)[last] = nil
	*h = (*h)[:last]
	ec.hidx = -1
	if i != last {
		h.down(i)
		h.up(i)
	}
}

// due is ec's current deadline (0: none).
func (ec *loopConn) due() int64 {
	switch ec.state {
	case stHeader, stHello, stQueued:
		return ec.deadline
	case stConnecting:
		if ec.dial == nil {
			return 0 // Connector.Connect bounds itself
		}
		return ec.deadline
	case stOpen:
		if ec.idle <= 0 {
			return 0
		}
		return ec.last + int64(ec.idle)
	}
	return 0
}

// arm makes sure ec's timer fires no later than its deadline. A later
// deadline (activity) leaves the timer alone: it re-arms when it fires.
func (ec *loopConn) arm() {
	d := ec.due()
	switch {
	case d == 0:
	case ec.hidx < 0:
		ec.sched = d
		ec.l.timers.push(ec)
	case d < ec.sched:
		ec.sched = d
		ec.l.timers.up(ec.hidx)
	}
}

// nextDeadline is the earliest timer of the loop (0: none).
func (l *evLoop) nextDeadline() int64 {
	var next int64
	if len(l.timers) > 0 {
		next = l.timers[0].sched
	}
	for _, el := range l.retries {
		if next == 0 || el.retry < next {
			next = el.retry
		}
	}
	return next
}

func (l *evLoop) runTimers() {
	now := time.Now().UnixNano()
	if len(l.retries) > 0 {
		keep := l.retries[:0]
		for _, el := range l.retries {
			if el.retry <= now {
				el.retry = 0
				l.resume(el)
			} else {
				keep = append(keep, el)
			}
		}
		l.retries = keep
	}
	for len(l.timers) > 0 && l.timers[0].sched <= now {
		ec := l.timers[0]
		l.timers.remove(ec)
		if d := ec.due(); d == 0 || d > now {
			ec.arm()
			continue
		}
		l.now = time.Unix(0, now)
		l.safely(ec, ec.expire)
	}
}

func (ec *loopConn) expire() {
	switch ec.state {
	case stHeader:
		ec.headerFailed(proxyproto.ReasonTimeout)
	case stHello:
		// Server-speaks-first protocols send nothing: route what there is.
		sni, err := tlshello.ParseScratch(ec.hello, &ec.l.sni)
		if err != nil {
			sni = nil
		}
		ec.route(sni)
	case stQueued:
		ec.dial.QueueTimedOut()
		ec.connectFailed(ec.dial.Err())
	case stConnecting:
		ec.attemptFailed("", os.ErrDeadlineExceeded)
	case stOpen:
		ec.fail(&ec.cl, "idle")
	}
}

// keepAliveFD is socket.keepAlive for a descriptor accepted by a loop,
// which also checks TCP_NODELAY (Go sets it on the connections it
// accepts; a loop must do the same).
func (s *socket) keepAliveFD(fd int) {
	if s.ka.Load() == kaInherited {
		return
	}
	if s.ka.Load() == kaUnknown {
		on, _ := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		idle, _ := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
		intvl, _ := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL)
		cnt, _ := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT)
		nd, _ := syscall.GetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
		if on == 1 && idle == kaIdle && intvl == kaInterval && cnt == kaCount && nd != 0 {
			s.ka.Store(kaInherited)
			return
		}
		s.ka.Store(kaPerConn)
	}
	setKeepAlive(fd)
	_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
}

// epollPoll is epoll_wait with a zero timeout as a raw syscall.
func epollPoll(ep int, events []syscall.EpollEvent) (int, error) {
	r, _, e := syscall.RawSyscall6(syscall.SYS_EPOLL_PWAIT, uintptr(ep),
		uintptr(unsafe.Pointer(&events[0])), uintptr(len(events)), 0, 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

// Nonblocking socket calls as raw syscalls: they never block, so the
// loop's thread keeps its P (see epollPoll), and the addresses live in the
// loop instead of being allocated per call.

func rawRead(fd int, p []byte) (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_READ, uintptr(fd), uintptr(unsafe.Pointer(unsafe.SliceData(p))), uintptr(len(p)))
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func rawWrite(fd int, p []byte) (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_WRITE, uintptr(fd), uintptr(unsafe.Pointer(unsafe.SliceData(p))), uintptr(len(p)))
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

func rawSocket(family int) (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_SOCKET, uintptr(family),
		syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

// accept4 accepts a connection from the nonblocking listener fd.
func (l *evLoop) accept4(fd int) (int, netip.AddrPort, error) {
	alen := uint32(syscall.SizeofSockaddrAny)
	r, _, e := syscall.RawSyscall6(syscall.SYS_ACCEPT4, uintptr(fd), uintptr(unsafe.Pointer(&l.rsa)),
		uintptr(unsafe.Pointer(&alen)), syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0, 0)
	if e != 0 {
		return -1, netip.AddrPort{}, e
	}
	return int(r), rawAddrPort(&l.rsa), nil
}

func rawAddrPort(rsa *syscall.RawSockaddrAny) netip.AddrPort {
	switch rsa.Addr.Family {
	case syscall.AF_INET:
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa))
		pb := (*[2]byte)(unsafe.Pointer(&sa.Port))
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(pb[0])<<8|uint16(pb[1]))
	case syscall.AF_INET6:
		sa := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa))
		pb := (*[2]byte)(unsafe.Pointer(&sa.Port))
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), uint16(pb[0])<<8|uint16(pb[1]))
	}
	return netip.AddrPort{}
}

// connect starts a nonblocking connect of fd to ap.
func (l *evLoop) connect(fd int, ap netip.AddrPort) error {
	var ptr unsafe.Pointer
	var n uintptr
	port := ap.Port()
	if a := ap.Addr(); a.Is4() {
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
	_, _, e := syscall.RawSyscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(ptr), n)
	if e != 0 {
		return e
	}
	return nil
}
