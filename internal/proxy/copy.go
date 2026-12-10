package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Copy engines (design note section 4.3). The default is "buffered"; the
// load test (section 8.4) measured it against "splice": at 50k mostly idle
// connections splice holds two pipes per connection (4 more fds and their
// kernel memory) and its bounded rounds wake every idle direction every
// roundMaxWait, which used most of the CPU of a 2-vCPU proxy. Internal
// setting for the load tests only: NFSYNC_PROXY_COPY_ENGINE=splice.
const (
	engineBuffered = "buffered"
	engineSplice   = "splice"
)

var copyEngine = func() string {
	if os.Getenv("NFSYNC_PROXY_COPY_ENGINE") == engineSplice {
		return engineSplice
	}
	return engineBuffered
}()

// copyDir copies src→dst until EOF, a failure or idleness, with the
// configured engine. It returns "fin" after EOF (having half-closed dst),
// "rst" on a reset by src's peer, "idle" when the connection was idle in
// both directions for idle (or dst accepted no data for that long), or
// "error".
func copyDir(c *conn, src, dst *net.TCPConn, idle time.Duration, n *atomic.Int64) string {
	if copyEngine == engineSplice {
		return copySplice(c, src, dst, idle, n)
	}
	return copyBuffered(c, src, dst, idle, n)
}

const copyBufSize = 32 << 10

var copyBufs = sync.Pool{New: func() any { b := make([]byte, copyBufSize); return &b }}

// copyBuffered waits for src to become readable without holding a buffer,
// then borrows one from copyBufs, copies what is there and gives it back.
// An idle direction holds no buffer and no pipe, and wakes only when its
// idle deadline passes. Every chunk updates the connection's last activity,
// so there are no rounds: the deadline is last activity + idle, and an
// expired deadline closes the connection only if neither direction moved a
// byte since (the other direction may have extended lastActivity).
func copyBuffered(c *conn, src, dst *net.TCPConn, idle time.Duration, n *atomic.Int64) string {
	rc, err := src.SyscallConn()
	if err != nil {
		return "error"
	}
	var (
		peekErr  syscall.Errno
		one      [1]byte
		writeSet time.Time // when dst's write deadline was last refreshed
	)
	// readable reports whether src has data, EOF or a pending error,
	// without consuming anything. MSG_PEEK checks the socket's actual
	// state, so data left unread by the previous chunk is seen even though
	// the runtime's poller is edge-triggered.
	readable := func(fd uintptr) bool {
		_, _, e := syscall.Syscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&one[0])), 1,
			syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
		if e == syscall.EAGAIN || e == syscall.EINTR {
			return false // the runtime waits for readability, or the deadline
		}
		peekErr = e
		return true
	}
	for {
		last := time.Unix(0, c.lastActivity.Load())
		_ = src.SetReadDeadline(last.Add(idle))
		peekErr = 0
		if err := rc.Read(readable); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if time.Since(time.Unix(0, c.lastActivity.Load())) >= idle {
					return "idle"
				}
				continue // the other direction was active: re-arm
			}
			return "error" // closed by abort, or another failure
		}
		if peekErr != 0 {
			if peekErr == syscall.ECONNRESET {
				return "rst"
			}
			return "error"
		}
		bp := copyBufs.Get().(*[]byte)
		how := copyChunks(c, rc, dst, *bp, idle, n, &writeSet)
		copyBufs.Put(bp)
		if how != "" {
			return how
		}
	}
}

// copyChunks reads from src (through rc, non-blocking) and writes to dst
// until src has nothing more to read now. It returns "" to wait again, or
// how the direction ended.
func copyChunks(c *conn, rc syscall.RawConn, dst *net.TCPConn, buf []byte, idle time.Duration, n *atomic.Int64, writeSet *time.Time) string {
	for {
		var k int
		var rerr error
		if err := rc.Read(func(fd uintptr) bool {
			k, rerr = syscall.Read(int(fd), buf)
			return true
		}); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "" // the deadline passed mid-copy: the caller re-arms it
			}
			return "error"
		}
		switch {
		case rerr == syscall.EAGAIN:
			return ""
		case rerr == syscall.EINTR:
			continue
		case rerr == syscall.ECONNRESET:
			return "rst"
		case rerr != nil:
			return "error"
		case k == 0:
			_ = dst.CloseWrite()
			return "fin"
		}
		// A write blocks only while dst's send buffer is full; refreshing
		// its deadline at most every idle/4 saves a timer update per chunk.
		if now := time.Now(); now.Sub(*writeSet) > idle/4 {
			_ = dst.SetWriteDeadline(now.Add(idle))
			*writeSet = now
		}
		if _, err := dst.Write(buf[:k]); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return "idle" // dst accepted no data for longer than the timeout
			}
			return "error"
		}
		n.Add(int64(k))
		c.touch()
		if k < len(buf) {
			return "" // most likely drained; the peek decides
		}
	}
}

// copySplice copies src→dst in bounded rounds with splice(2) (section 4.4).
func copySplice(c *conn, src, dst *net.TCPConn, idle time.Duration, n *atomic.Int64) string {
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
