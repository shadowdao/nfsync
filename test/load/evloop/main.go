//go:build ignore

// Measurement prototype for the decision in docs/design/builtin-proxy.md
// section 8.4: the CPU cost per connection of a Go TCP forwarder built on
// an epoll event loop (one locked thread per CPU, SO_REUSEPORT listeners,
// nonblocking connect, read/write copy, half-close) instead of goroutines.
// It has none of the proxy's features and is not built (build tag).
// Run: go run test/load/evloop/main.go -port 8443 -backends HOST:PORT,...
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
)

type side struct {
	fd      int
	peer    *side
	c       *pconn
	pending []byte // unwritten bytes destined for this side
	rdDone  bool   // EOF read from this side
	wrShut  bool   // shutdown(SHUT_WR) sent to this side
}

type pconn struct {
	cl, sv     side
	connecting bool
	closed     bool
}

type loop struct {
	ep    int
	lfd   int
	sides map[int]*side
	buf   []byte
	bk    []syscall.SockaddrInet4
	next  int
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func listener(port int) int {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	check(err)
	check(syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
	check(syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 0xf /* SO_REUSEPORT */, 1))
	check(syscall.Bind(fd, &syscall.SockaddrInet4{Port: port}))
	check(syscall.Listen(fd, 65535))
	return fd
}

func (l *loop) add(s *side, ev uint32) {
	l.sides[s.fd] = s
	check(syscall.EpollCtl(l.ep, syscall.EPOLL_CTL_ADD, s.fd, &syscall.EpollEvent{Events: ev, Fd: int32(s.fd)}))
}

func (l *loop) closeConn(c *pconn) {
	if c.closed {
		return
	}
	c.closed = true
	for _, s := range []*side{&c.cl, &c.sv} {
		if s.fd >= 0 {
			delete(l.sides, s.fd)
			syscall.Close(s.fd)
		}
	}
}

func (l *loop) accept() {
	for {
		nfd, _, err := syscall.Accept4(l.lfd, syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC)
		if err != nil {
			return // EAGAIN or other: wait for the next event
		}
		syscall.SetsockoptInt(nfd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		sfd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			syscall.Close(nfd)
			continue
		}
		syscall.SetsockoptInt(sfd, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		sa := l.bk[l.next%len(l.bk)]
		l.next++
		c := &pconn{connecting: true}
		c.cl = side{fd: nfd, c: c}
		c.sv = side{fd: sfd, c: c}
		c.cl.peer, c.sv.peer = &c.sv, &c.cl
		if err := syscall.Connect(sfd, &sa); err != nil && err != syscall.EINPROGRESS {
			syscall.Close(nfd)
			syscall.Close(sfd)
			continue
		}
		const ev = syscall.EPOLLIN | syscall.EPOLLOUT | syscall.EPOLLRDHUP | -syscall.EPOLLET
		l.add(&c.cl, uint32(ev))
		l.add(&c.sv, uint32(ev))
	}
}

// flush writes s.pending to s; false on a fatal error.
func (l *loop) flush(s *side) bool {
	for len(s.pending) > 0 {
		n, err := syscall.Write(s.fd, s.pending)
		if err == syscall.EAGAIN {
			return true
		}
		if err != nil {
			return false
		}
		s.pending = s.pending[n:]
	}
	s.pending = nil
	if s.peer.rdDone && !s.wrShut {
		syscall.Shutdown(s.fd, syscall.SHUT_WR)
		s.wrShut = true
	}
	return true
}

// pump copies from src to src.peer until EAGAIN, EOF or a full peer.
func (l *loop) pump(src *side) bool {
	dst := src.peer
	for !src.rdDone && len(dst.pending) == 0 {
		n, err := syscall.Read(src.fd, l.buf)
		if err == syscall.EAGAIN {
			return true
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return false
		}
		if n == 0 {
			src.rdDone = true
			if !dst.wrShut {
				syscall.Shutdown(dst.fd, syscall.SHUT_WR)
				dst.wrShut = true
			}
			return true
		}
		w, err := syscall.Write(dst.fd, l.buf[:n])
		if err == syscall.EAGAIN {
			w, err = 0, nil
		}
		if err != nil {
			return false
		}
		if w < n {
			dst.pending = append([]byte(nil), l.buf[w:n]...)
		}
	}
	return true
}

func (l *loop) event(s *side, ev uint32) {
	c := s.c
	if c.closed {
		return
	}
	if c.connecting && s == &c.sv {
		if ev&(syscall.EPOLLOUT|syscall.EPOLLERR|syscall.EPOLLHUP) != 0 {
			if e, _ := syscall.GetsockoptInt(s.fd, syscall.SOL_SOCKET, syscall.SO_ERROR); e != 0 {
				l.closeConn(c)
				return
			}
			c.connecting = false
			// The client may have sent data while we connected.
			if !l.pump(&c.cl) {
				l.closeConn(c)
				return
			}
		}
	}
	if c.connecting {
		return // client data waits until the server side is up
	}
	if ev&syscall.EPOLLOUT != 0 && !l.flush(s) {
		l.closeConn(c)
		return
	}
	if ev&(syscall.EPOLLIN|syscall.EPOLLRDHUP|syscall.EPOLLHUP|syscall.EPOLLERR) != 0 {
		if !l.pump(s) {
			l.closeConn(c)
			return
		}
	}
	if c.cl.rdDone && c.sv.rdDone && c.cl.pending == nil && c.sv.pending == nil {
		l.closeConn(c)
	}
}

func (l *loop) run() {
	runtime.LockOSThread()
	evs := make([]syscall.EpollEvent, 256)
	for {
		n, err := syscall.EpollWait(l.ep, evs, -1)
		if err == syscall.EINTR {
			continue
		}
		check(err)
		for i := 0; i < n; i++ {
			fd := int(evs[i].Fd)
			if fd == l.lfd {
				l.accept()
				continue
			}
			if s := l.sides[fd]; s != nil {
				l.event(s, evs[i].Events)
			}
		}
	}
}

func main() {
	port := flag.Int("port", 8443, "")
	backends := flag.String("backends", "127.0.0.1:9000,127.0.0.1:9010,127.0.0.1:9011,127.0.0.1:9012", "")
	loops := flag.Int("loops", runtime.GOMAXPROCS(0), "")
	flag.Parse()
	var bk []syscall.SockaddrInet4
	for _, b := range strings.Split(*backends, ",") {
		ap := netip.MustParseAddrPort(b)
		bk = append(bk, syscall.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()})
	}
	for i := 0; i < *loops; i++ {
		ep, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
		check(err)
		l := &loop{ep: ep, lfd: listener(*port), sides: map[int]*side{}, buf: make([]byte, 32<<10), bk: bk, next: i}
		check(syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, l.lfd, &syscall.EpollEvent{Events: syscall.EPOLLIN | -syscall.EPOLLET&0xffffffff, Fd: int32(l.lfd)}))
		if i < *loops-1 {
			go l.run()
			continue
		}
		l.run() // the last loop runs on the main goroutine
	}
}
