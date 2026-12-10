package backend

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"
)

// Dialing is one client connection's connect attempts made by a caller that dials the sockets
// itself (the proxy's event loops, which connect without blocking). It applies the same server
// choice, retry and accounting rules as Connect: Next picks the server of each attempt, and the
// caller reports each attempt's outcome with Failed or Connected. A Dialing is used by one
// goroutine at a time.
type Dialing struct {
	m        *Manager
	b        *backend
	client   netip.Addr
	tried    []*server
	triedBuf [MaxAttempts]*server
	cur      *server
	start    time.Time
	info     ServerInfo
	lastErr  error
	done     atomic.Bool // released (after Connected) or abandoned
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
	d.m, d.b, d.client = m, m.table.Load().backends[backendName], client
	d.triedBuf = [MaxAttempts]*server{}
	d.tried = d.triedBuf[:0]
	d.cur, d.start, d.lastErr = nil, time.Time{}, nil
	d.info = ServerInfo{Backend: backendName}
	d.done.Store(false)
}

// Next picks the server of the next attempt and counts the connection as active on it. ok is
// false when no attempt is left; Err then tells why.
func (d *Dialing) Next() (ap netip.AddrPort, timeout time.Duration, ok bool) {
	if d.cur != nil {
		panic("backend: Dialing.Next during an attempt")
	}
	if d.b == nil || len(d.tried) >= MaxAttempts {
		return ap, 0, false
	}
	srv := d.m.pick(d.b, d.client, d.tried)
	if srv == nil {
		return ap, 0, false
	}
	d.tried = append(d.tried, srv)
	ap = *srv.addr.Load()
	d.info.Name, d.info.Addr, d.info.Attempts = srv.id.server, ap, len(d.tried)
	srv.active.Add(1)
	d.cur, d.start = srv, time.Now()
	return ap, time.Duration(d.m.connectTimeout.Load()), true
}

// Failed ends the current attempt with err, classified as for Connect (reason, if not empty,
// overrides the classification: ReasonHeaderWrite).
func (d *Dialing) Failed(reason string, err error) {
	srv := d.cur
	d.cur = nil
	srv.active.Add(-1)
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

// Release ends the connection on its server (after Connected) or abandons a current attempt.
// Extra calls are ignored.
func (d *Dialing) Release() {
	if d.done.CompareAndSwap(false, true) && d.cur != nil {
		d.cur.active.Add(-1)
		d.cur = nil
	}
}

// Info describes the server of the last attempt.
func (d *Dialing) Info() ServerInfo { return d.info }

// Err is the error of a Dialing whose attempts are used up: ErrNoServer when no attempt was made,
// as Connect returns it.
func (d *Dialing) Err() error {
	if len(d.tried) == 0 {
		return ErrNoServer
	}
	return fmt.Errorf("backend %s: %d connect attempts failed, last: %w", d.info.Backend, d.info.Attempts, d.lastErr)
}
