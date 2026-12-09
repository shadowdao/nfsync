package proxy

import (
	"errors"
	"net"
	"sync"
	"time"
)

// socket is one listening socket, shared by every config generation that
// has a listener on its address and port.
type socket struct {
	key  string
	ln   net.Listener
	once sync.Once
	done chan struct{}
}

func (s *socket) close() {
	s.once.Do(func() {
		close(s.done)
		_ = s.ln.Close()
	})
}

// limiter is a counting semaphore whose size can change.
type limiter struct {
	mu  sync.Mutex
	max int // <= 0: unlimited
	n   int
	ch  chan struct{} // closed on every release
}

func newLimiter(max int) *limiter { return &limiter{max: max, ch: make(chan struct{})} }

func (l *limiter) setMax(max int) {
	l.mu.Lock()
	l.max = max
	close(l.ch)
	l.ch = make(chan struct{})
	l.mu.Unlock()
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
	close(l.ch)
	l.ch = make(chan struct{})
	l.mu.Unlock()
}

// listenerLimiter returns the per-listener limiter for name, sized max.
func (p *Proxy) listenerLimiter(name string, max int) *limiter {
	v, _ := p.limiters.LoadOrStore(name, newLimiter(max))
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
			p.limitEvent(name, "listener")
		}
		if !ok {
			return
		}
		ok, waited = p.global.acquire(s.done)
		if waited {
			p.m.LimitReached(name, "global")
			p.limitEvent(name, "global")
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
			defer p.wg.Done()
			defer ll.release()
			defer p.global.release()
			p.handle(c, name)
		}()
	}
}
