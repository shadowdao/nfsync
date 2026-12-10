// Package endpoint is the HTTP endpoint of `nfsync proxy` (/healthz,
// /status, /metrics) and its Prometheus metrics. See
// docs/design/builtin-proxy.md, sections 2.9 and 3.7.
//
// It does not import internal/proxy: the daemon wires the two together, and
// *Metrics satisfies both proxy.Metrics and backend.Metrics.
package endpoint

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/shadowdao/nfsync/internal/proxy/proxyproto"
)

// v2SigLen is the length of the PROXY v2 signature, the most bytes Detect
// needs to decide.
const v2SigLen = 12

// ErrHeaderTimeout is returned by the first Read of a wrapped connection
// when the optional PROXY header did not complete within the header timeout.
var ErrHeaderTimeout = errors.New("endpoint: PROXY header timeout")

// WrapOptionalProxy returns a listener whose connections strip an optional
// PROXY v1/v2 header (section 2.9: an NLB with PROXY v2 enabled in the
// target group sends one to the health check port too).
//
// Accept never reads: the header is sniffed in the connection's first Read,
// so a client that sends nothing cannot block other connections. Bytes that
// do not start a PROXY signature are delivered unchanged. A header that is
// detected but malformed, incomplete at EOF or not complete within
// headerTimeout of Accept (absolute) closes the connection. The header's
// addresses are ignored: RemoteAddr stays the TCP peer.
func WrapOptionalProxy(ln net.Listener, headerTimeout time.Duration) net.Listener {
	return &optListener{Listener: ln, timeout: headerTimeout}
}

type optListener struct {
	net.Listener
	timeout time.Duration
}

func (l *optListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newOptConn(c, time.Now().Add(l.timeout)), nil
}

// optConn strips an optional PROXY header in its first Read.
type optConn struct {
	net.Conn
	headerDeadline time.Time

	readMu  sync.Mutex // serialises Read
	sniffed bool       // header phase finished (readMu)
	pending []byte     // bytes read in the header phase, not yet returned (readMu)
	err     error      // sticky error from the header phase (readMu)

	dlMu       sync.Mutex
	inHeader   bool      // header phase running (dlMu)
	userReadDL time.Time // read deadline the user last set (dlMu)
}

func newOptConn(c net.Conn, headerDeadline time.Time) *optConn {
	return &optConn{Conn: c, headerDeadline: headerDeadline}
}

func (c *optConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if !c.sniffed {
		c.sniffed = true
		c.pending, c.err = c.sniff()
	}
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

// sniff runs the header phase. It returns the bytes to deliver before the
// rest of the stream and a sticky error to return after them.
func (c *optConn) sniff() (rest []byte, stickyErr error) {
	c.dlMu.Lock()
	c.inHeader = true
	_ = c.Conn.SetReadDeadline(earliest(c.userReadDL, c.headerDeadline))
	c.dlMu.Unlock()
	defer func() {
		c.dlMu.Lock()
		c.inHeader = false
		_ = c.Conn.SetReadDeadline(c.userReadDL)
		c.dlMu.Unlock()
	}()

	buf := make([]byte, 0, v2SigLen)
	sig := proxyproto.SignatureNeedMore
	for sig == proxyproto.SignatureNeedMore {
		n, err := c.Conn.Read(buf[len(buf):v2SigLen])
		buf = buf[:len(buf)+n]
		if n > 0 {
			sig = proxyproto.Detect(buf)
		}
		if err != nil && sig == proxyproto.SignatureNeedMore {
			if len(buf) == 0 && errors.Is(err, io.EOF) {
				return nil, io.EOF // closed without sending anything
			}
			if len(buf) > 0 && !isTimeout(err) {
				// EOF (or a read error) on a strict prefix of a signature:
				// not a header; hand the bytes on, then the error.
				return buf, err
			}
			return c.fail(err)
		}
		if err != nil && sig == proxyproto.SignatureNone {
			return buf, err
		}
	}
	if sig == proxyproto.SignatureNone {
		return buf, nil
	}
	// V1 or V2: parse, reading exactly what Parse asks for.
	for {
		_, n, err := proxyproto.Parse(buf)
		if err == nil {
			return buf[n:], nil
		}
		if !errors.Is(err, proxyproto.ErrNeedMore) {
			return c.fail(err)
		}
		if len(buf)+n > proxyproto.MaxV2HeaderLen {
			return c.fail(&proxyproto.Error{Reason: proxyproto.ReasonTooLong})
		}
		buf = growTo(buf, len(buf)+n)
		got, rerr := io.ReadFull(c.Conn, buf[len(buf):len(buf)+n])
		buf = buf[:len(buf)+got]
		if rerr != nil {
			return c.fail(rerr)
		}
	}
}

// fail closes the connection; the error is sticky.
func (c *optConn) fail(err error) ([]byte, error) {
	_ = c.Conn.Close()
	if isTimeout(err) {
		c.dlMu.Lock()
		user := c.userReadDL
		c.dlMu.Unlock()
		// The user's own deadline may have been the earlier one; report
		// the header timeout only when it was ours.
		if user.IsZero() || !user.Before(c.headerDeadline) {
			return nil, ErrHeaderTimeout
		}
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF // EOF inside a header (ReadFull returns ErrUnexpectedEOF mid-read)
	}
	return nil, err
}

func (c *optConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	defer c.dlMu.Unlock()
	c.userReadDL = t
	if c.inHeader {
		t = earliest(t, c.headerDeadline)
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *optConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.SetReadDeadline(t)
}

func earliest(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case a.Before(b):
		return a
	}
	return b
}

func growTo(b []byte, n int) []byte {
	if cap(b) >= n {
		return b
	}
	nb := make([]byte, len(b), max(n, min(2*cap(b), proxyproto.MaxV2HeaderLen)))
	copy(nb, b)
	return nb
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
