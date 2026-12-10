package proxy

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// socket is one listening socket, shared by every config generation that
// has a listener on its address and port.
type socket struct {
	key string
	ln  net.Listener // goroutine engine
	// fd is the socket's descriptor when event loops (ev) accept from it,
	// else -1; ln is then closed (see takeFD).
	fd   int
	ev   *evEngine
	udp  bool // a UDP listener's socket, served by one loop (evudp.go)
	once sync.Once
	done chan struct{}
	// ka records whether accepted sockets keep the keepalive settings
	// prepareListener put on the listener: kaUnknown until the first
	// connection has been checked (see keepAlive).
	ka atomic.Int32
}

const (
	kaUnknown int32 = iota
	kaInherited
	kaPerConn
)

func (s *socket) close() {
	s.once.Do(func() {
		close(s.done)
		if s.udp {
			// The owning loop closes the descriptor once its flows end.
			if !s.ev.removeUDP(s) {
				_ = syscall.Close(s.fd)
			}
			return
		}
		if s.fd >= 0 {
			s.ev.removeListener(s)
			_ = syscall.Close(s.fd)
			return
		}
		_ = s.ln.Close()
	})
}

// limiter is a counting semaphore whose size can change.
type limiter struct {
	mu  sync.Mutex
	max int // <= 0: unlimited
	n   int
	ch  chan struct{} // closed to wake waiters
	// waiters is set when someone waits on ch: release replaces ch only
	// then (an allocation per release showed in the profile at 10k+
	// connections/s).
	waiters bool
	// notes are one-shot callbacks of event loops waiting for a slot
	// (notify).
	notes []func()
}

func newLimiter(max int) *limiter { return &limiter{max: max, ch: make(chan struct{})} }

func (l *limiter) setMax(max int) {
	l.mu.Lock()
	l.max = max
	notes := l.wake()
	l.mu.Unlock()
	run(notes)
}

// tryAcquire takes a slot if one is free.
func (l *limiter) tryAcquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max <= 0 || l.n < l.max {
		l.n++
		return true
	}
	return false
}

// notify calls f once when a slot may have become free (at once if one is
// free now). f runs on the releasing goroutine and must not block.
func (l *limiter) notify(f func()) {
	l.mu.Lock()
	if l.max <= 0 || l.n < l.max {
		l.mu.Unlock()
		f()
		return
	}
	l.notes = append(l.notes, f)
	l.mu.Unlock()
}

func run(fs []func()) {
	for _, f := range fs {
		f()
	}
}

// acquire takes a slot, waiting while the limit is reached. It returns
// false if done closes first, and waited reports whether it had to wait.
func (l *limiter) acquire(done <-chan struct{}) (ok, waited bool) {
	for {
		l.mu.Lock()
		if l.max <= 0 || l.n < l.max {
			l.n++
			l.mu.Unlock()
			return true, waited
		}
		ch := l.ch
		l.waiters = true
		l.mu.Unlock()
		waited = true
		select {
		case <-ch:
		case <-done:
			return false, waited
		}
	}
}

func (l *limiter) release() {
	l.mu.Lock()
	l.n--
	notes := l.wake()
	l.mu.Unlock()
	run(notes)
}

// wake wakes every waiter, which then re-checks the limit, and returns the
// notify callbacks to call once l.mu is released. l.mu is held.
func (l *limiter) wake() []func() {
	if l.waiters {
		close(l.ch)
		l.ch = make(chan struct{})
		l.waiters = false
	}
	notes := l.notes
	l.notes = nil
	return notes
}

// listenerLimiter returns the per-listener limiter for name, sized max.
func (p *Proxy) listenerLimiter(name string, max int) *limiter {
	v, ok := p.limiters.Load(name)
	if !ok {
		// LoadOrStore alone would build a limiter per connection.
		v, _ = p.limiters.LoadOrStore(name, newLimiter(max))
	}
	l := v.(*limiter)
	l.mu.Lock()
	changed := l.max != max
	l.mu.Unlock()
	if changed {
		l.setMax(max)
	}
	return l
}

// acceptLoop accepts connections on s until it is closed. Limits are
// taken before Accept, so at the limit new connections wait in the
// kernel's accept queue instead of being accepted and reset (section 2.8).
func (p *Proxy) acceptLoop(s *socket) {
	defer p.wg.Done()
	backoff := time.Duration(0)
	for {
		snap := p.snap.Load()
		name, ok := snap.byBind[s.key]
		if !ok {
			// Removed in a newer generation; Apply closes the socket.
			select {
			case <-s.done:
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}
		pol := snap.policies[name]
		ll := p.listenerLimiter(name, pol.l.MaxConnections)
		ok, waited := ll.acquire(s.done)
		if waited {
			p.m.LimitReached(name, "listener")
			p.limitEvent(name, "listener", p.log)
		}
		if !ok {
			return
		}
		ok, waited = p.global.acquire(s.done)
		if waited {
			p.m.LimitReached(name, "global")
			p.limitEvent(name, "global", p.log)
		}
		if !ok {
			ll.release()
			return
		}
		c, err := s.ln.Accept()
		if err != nil {
			ll.release()
			p.global.release()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// EMFILE and similar: back off like net/http.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			p.log.Warn("proxy accept error", "listener", name, "err", err, "retry_in", backoff)
			select {
			case <-s.done:
				return
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		p.wg.Add(1)
		go func() {
			growStack(len(name))
			defer p.wg.Done()
			defer ll.release()
			defer p.global.release()
			p.handle(c, name, s)
		}()
	}
}

// growStack makes the runtime grow a new handler goroutine's stack once,
// to the size the dial path needs, while the stack is still shallow: the
// runtime sizes a grown stack to fit the frame that overflowed it. Growing
// step by step inside the dial copies and adjusts the deep frames each time
// (newstack was about 8% of the proxy's CPU at 10k connections/s, section
// 8.4). The garbage collector shrinks the stack again once the connection
// idles. i is any value: a runtime index keeps the frame from being
// optimised away.
//
//go:noinline
func growStack(i int) byte {
	// 6 KiB measured as good as 14 KiB, 30 KiB worse (section 8.4).
	const growStackBytes = 6 << 10
	var b [growStackBytes]byte
	b[uint(i)%growStackBytes] = 1
	return b[uint(i+1)%growStackBytes]
}
