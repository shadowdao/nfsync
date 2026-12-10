package backend

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Pick is the outcome of Dialing.Next.
type Pick int

const (
	// PickOK: an attempt to the returned address starts; report it with Failed or Connected.
	PickOK Pick = iota
	// PickNone: no attempt is left, or no server is eligible; Err tells why.
	PickNone
	// PickFull: every eligible server is full (or other connections are queued ahead): call
	// Wait, or treat the connection as refused (UDP).
	PickFull
)

// Dialing is one client connection's connect attempts made by a caller that dials the sockets
// itself (the proxy's event loops, which connect without blocking). It applies the same server
// choice, retry, queueing and accounting rules as Connect: Next picks the server of each
// attempt, the caller reports each attempt's outcome with Failed or Connected, and Release ends
// the connection. When Next returns PickFull the caller queues with Wait and calls Next again
// once woken, or gives up with Cancel or QueueTimedOut. A Dialing is used by one goroutine at a
// time (Wait's wake function is the only call made from elsewhere).
//
// After an Update, Next uses the current config's backend of the same name.
type Dialing struct {
	m        *Manager
	client   netip.Addr
	tried    []*server
	triedBuf [MaxAttempts]*server
	cur      *server
	start    time.Time
	info     ServerInfo
	lastErr  error
	qtimeout bool        // QueueTimedOut was called
	done     atomic.Bool // released (after Connected) or abandoned

	// Queue state. waitq is the owner's: set by Wait until Next or Cancel. The fields below it
	// are guarded by waitq.mu.
	waitq      *queue
	wake       func()
	prev, next *Dialing
	queued     bool
	granted    *server // a slot handed over by the queue, counted on the server
}

// queue is a backend's FIFO of waiting Dialings. One per backend name, kept across Update.
type queue struct {
	name       string
	mu         sync.Mutex
	head, tail *Dialing
	n          atomic.Int64 // waiters; written under mu
}

// Dials reports whether Dialing may be used: false when Options.Dial replaced the real dialer
// (tests), whose connections a caller could not reproduce by dialing itself.
func (m *Manager) Dials() bool { return !m.dialInjected }

// StartConnect begins the connect attempts of a client connection to the named backend.
func (m *Manager) StartConnect(backendName string, client netip.Addr) *Dialing {
	d := &Dialing{}
	m.Begin(d, backendName, client)
	return d
}

// Begin is StartConnect into d, which may be reused once released (no allocation).
func (m *Manager) Begin(d *Dialing, backendName string, client netip.Addr) {
	if d.waitq != nil {
		d.Cancel()
	}
	d.m, d.client = m, client
	d.triedBuf = [MaxAttempts]*server{}
	d.tried = d.triedBuf[:0]
	d.cur, d.start, d.lastErr, d.qtimeout = nil, time.Time{}, nil, false
	d.info = ServerInfo{Backend: backendName}
	d.wake, d.prev, d.next, d.queued, d.granted = nil, nil, nil, false, nil
	d.done.Store(false)
}

// Next picks the server of the next attempt and counts the connection as active on it
// (PickOK); timeout is then the connect timeout. PickNone: no attempt is left or no server is
// eligible; Err tells why. PickFull: every eligible server is full, or connections are already
// queued; timeout is then timeouts.queue, and the caller should Wait (or give up). After Wait's
// wake, Next returns the server whose slot was handed over (already counted), or picks anew.
func (d *Dialing) Next() (ap netip.AddrPort, timeout time.Duration, r Pick) {
	if d.cur != nil {
		panic("backend: Dialing.Next during an attempt")
	}
	m := d.m
	srv := d.leave()
	if srv != nil && (!srv.live.Load() || !srv.eligible() || len(d.tried) >= MaxAttempts) {
		m.put(srv)
		srv = nil
	}
	if srv == nil {
		if len(d.tried) >= MaxAttempts {
			return ap, 0, PickNone
		}
		b := m.table.Load().backends[d.info.Backend]
		if b == nil {
			return ap, 0, PickNone
		}
		srv, r = m.pick(b, d.client, d.tried, b.q.n.Load() > 0)
		switch r {
		case PickNone:
			return ap, 0, PickNone
		case PickFull:
			return ap, time.Duration(m.queueTimeout.Load()), PickFull
		}
	}
	d.tried = append(d.tried, srv)
	ap = *srv.addr.Load()
	d.info.Name, d.info.Addr, d.info.Attempts = srv.id.server, ap, len(d.tried)
	d.cur, d.start = srv, time.Now()
	return ap, time.Duration(m.connectTimeout.Load()), PickOK
}

// Wait queues d after Next returned PickFull. wake is called exactly once, from any
// goroutine, when a server's slot was handed to d or the waiters must re-evaluate (the backend
// was removed, or no server of it is eligible any more); the caller then calls Next. wake is
// not called when the caller Cancels first. wake runs with the queue's lock held: it must not
// block, nor call into the Manager or a Dialing.
//
// Wait returns false, without queueing and without calling wake, when a slot became free in
// the meantime (or the backend is gone): the caller should call Next again at once.
func (d *Dialing) Wait(wake func()) (queued bool) {
	if d.cur != nil {
		panic("backend: Dialing.Wait during an attempt")
	}
	if d.waitq != nil {
		d.Cancel()
	}
	m := d.m
	b := m.table.Load().backends[d.info.Backend]
	if b == nil {
		return false
	}
	q := b.q
	q.mu.Lock()
	defer q.mu.Unlock()
	d.wake, d.granted = wake, nil
	d.waitq = q
	q.pushLocked(m, d)
	// A slot may have been freed since Next (whose releaser saw no waiter): dispatch now.
	m.dispatchLocked(q, d)
	return d.queued
}

// Cancel leaves the queue (queue timeout, client gone). A slot already handed to d passes on
// to the next waiter. Safe when d is not queued.
func (d *Dialing) Cancel() {
	if srv := d.leave(); srv != nil {
		d.m.put(srv)
	}
}

// QueueTimedOut is Cancel at timeouts.queue: it counts Metrics.QueueTimeout and makes Err
// return ErrQueueTimeout.
func (d *Dialing) QueueTimedOut() {
	d.Cancel()
	d.qtimeout = true
	d.m.metrics.QueueTimeout(d.info.Backend)
}

// leave takes d out of its queue and returns the slot handed to it, if any.
func (d *Dialing) leave() *server {
	q := d.waitq
	if q == nil {
		return nil
	}
	d.waitq = nil
	q.mu.Lock()
	if d.queued {
		q.removeLocked(d.m, d)
	}
	g := d.granted
	d.granted, d.wake = nil, nil
	q.mu.Unlock()
	return g
}

// Failed ends the current attempt with err, classified as for Connect (reason, if not empty,
// overrides the classification: ReasonHeaderWrite). The slot on the server passes to a waiter
// of the queue, if any.
func (d *Dialing) Failed(reason string, err error) {
	srv := d.cur
	d.cur = nil
	d.m.put(srv)
	if reason == "" {
		reason = classify(err)
	}
	d.m.metrics.ConnectError(d.info.Backend, srv.id.server, reason)
	d.lastErr = fmt.Errorf("server %s (%s): %w", srv.id.server, d.info.Addr, err)
}

// Connected ends the current attempt with success. The connection stays counted on its server
// until Release.
func (d *Dialing) Connected() ServerInfo {
	d.info.ConnectTime = time.Since(d.start)
	d.m.metrics.ConnectLatency(d.info.Backend, d.info.ConnectTime)
	return d.info
}

// Release ends the connection on its server (after Connected), abandons a current attempt, or
// leaves the queue (as Cancel). The slot passes to a waiter of the queue, if any. Extra calls
// are ignored.
func (d *Dialing) Release() {
	if d.done.CompareAndSwap(false, true) {
		d.Cancel()
		if d.cur != nil {
			d.m.put(d.cur)
			d.cur = nil
		}
	}
}

// Info describes the server of the last attempt.
func (d *Dialing) Info() ServerInfo { return d.info }

// Err is the error of a Dialing whose attempts are used up: ErrQueueTimeout after
// QueueTimedOut, ErrNoServer when no attempt was made, as Connect returns them.
func (d *Dialing) Err() error {
	switch {
	case d.qtimeout:
		return ErrQueueTimeout
	case len(d.tried) == 0:
		return ErrNoServer
	}
	return fmt.Errorf("backend %s: %d connect attempts failed, last: %w", d.info.Backend, d.info.Attempts, d.lastErr)
}

// Queue internals. Lock order: queue.mu, then backend.mu (round robin). Neither is held while
// taking Manager.mu or server.mu.

func (q *queue) pushLocked(m *Manager, d *Dialing) {
	d.prev, d.next = q.tail, nil
	if q.tail != nil {
		q.tail.next = d
	} else {
		q.head = d
	}
	q.tail = d
	d.queued = true
	m.metrics.Queued(q.name, int(q.n.Add(1)))
}

func (q *queue) removeLocked(m *Manager, d *Dialing) {
	if d.prev != nil {
		d.prev.next = d.next
	} else {
		q.head = d.next
	}
	if d.next != nil {
		d.next.prev = d.prev
	} else {
		q.tail = d.prev
	}
	d.prev, d.next, d.queued = nil, nil, false
	m.metrics.Queued(q.name, int(q.n.Add(-1)))
}

// grantLocked removes the head waiter h and wakes it with srv (nil: re-evaluate), unless h is
// self (the Dialing in Wait, which returns instead).
func (q *queue) grantLocked(m *Manager, h *Dialing, srv *server, self *Dialing) {
	q.removeLocked(m, h)
	h.granted = srv
	if h != self {
		h.wake()
	}
}

// dispatchLocked hands free capacity of q's backend to waiters in order. When no server is
// eligible (or the backend is gone) it wakes every waiter without a slot.
func (m *Manager) dispatchLocked(q *queue, self *Dialing) {
	b := m.table.Load().backends[q.name]
	for h := q.head; h != nil; h = q.head {
		var srv *server
		r := PickNone
		if b != nil && b.q == q {
			srv, r = m.pick(b, h.client, h.tried, false)
		}
		switch r {
		case PickFull:
			return
		case PickNone:
			for h := q.head; h != nil; h = q.head {
				q.grantLocked(m, h, nil, self)
			}
			return
		}
		q.grantLocked(m, h, srv, self)
	}
}

// kick re-dispatches q after a change of eligibility or capacity.
func (m *Manager) kick(q *queue) {
	if q == nil || q.n.Load() == 0 {
		return
	}
	q.mu.Lock()
	m.dispatchLocked(q, nil)
	q.mu.Unlock()
}

// put ends a connection (or attempt) on s. With waiters queued, s's slot passes directly to
// the head waiter when s can take it (still eligible, within its limit, and not a backup while
// another server is eligible); otherwise the count drops and the queue is re-dispatched.
func (m *Manager) put(s *server) {
	q := s.q
	if q.n.Load() > 0 {
		q.mu.Lock()
		if h := q.head; h != nil && m.canHandOver(s) {
			q.grantLocked(m, h, s, nil)
		} else {
			s.active.Add(-1)
			m.dispatchLocked(q, nil)
		}
		q.mu.Unlock()
		return
	}
	s.active.Add(-1)
	// A waiter may have queued after the check above and seen s still full.
	m.kick(q)
}

func (m *Manager) canHandOver(s *server) bool {
	if !s.live.Load() || !s.eligible() {
		return false
	}
	if mc := s.maxConn.Load(); mc > 0 && s.active.Load() > mc {
		return false // the limit was lowered
	}
	if s.backup.Load() {
		b := m.table.Load().backends[s.id.backend]
		if b == nil {
			return false
		}
		for _, x := range b.servers {
			if !x.backup.Load() && x.eligible() {
				return false
			}
		}
	}
	return true
}
