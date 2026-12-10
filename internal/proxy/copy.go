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
// so there are no rounds: the read deadline is last activity + idle, set
// once and re-armed only when it fires, and an expired deadline closes the
// connection only if neither direction moved a byte since.
//
// The copy runs inside one RawConn.Read per deadline period. Each Read
// starts by resetting the runtime's readiness flag, so the first check is a
// MSG_PEEK on the socket itself. Within the Read, the callback returns
// false (wait) right after an EAGAIN read: the poller is edge-triggered,
// every arrival after that read sets the flag again, and nothing resets it
// before the wait. That saves the peek on every later wakeup.
func copyBuffered(c *conn, src, dst *net.TCPConn, idle time.Duration, n *atomic.Int64) string {
	rc, err := src.SyscallConn()
	if err != nil {
		return "error"
	}
	var (
		how      string    // set when the callback ends the copy
		bp       *[]byte   // borrowed while data flows; nil while waiting
		peeked   bool      // the socket was checked in this Read
		writeSet time.Time // when dst's write deadline was last refreshed
		one      [1]byte
	)
	release := func() {
		if bp != nil {
			copyBufs.Put(bp)
			bp = nil
		}
	}
	defer release()
	step := func(fd uintptr) bool {
		if !peeked {
			peeked = true
			_, _, e := syscall.Syscall6(syscall.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&one[0])), 1,
				syscall.MSG_PEEK|syscall.MSG_DONTWAIT, 0, 0)
			if e == syscall.EAGAIN {
				return false
			}
			// Data, EOF, an error or EINTR: the read below tells which.
		}
		for {
			if bp == nil {
				bp = copyBufs.Get().(*[]byte)
			}
			buf := *bp
			k, err := syscall.Read(int(fd), buf)
			switch {
			case err == syscall.EAGAIN:
				release()
				return false
			case err == syscall.EINTR:
				continue
			case err == syscall.ECONNRESET:
				how = "rst"
				return true
			case err != nil:
				how = "error"
				return true
			case k == 0:
				_ = dst.CloseWrite()
				how = "fin"
				return true
			}
			// A write blocks only while dst's send buffer is full;
			// refreshing its deadline at most every idle/4 saves a timer
			// update per chunk.
			if now := time.Now(); now.Sub(writeSet) > idle/4 {
				_ = dst.SetWriteDeadline(now.Add(idle))
				writeSet = now
			}
			if _, err := dst.Write(buf[:k]); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					how = "idle" // dst accepted no data for longer than the timeout
				} else {
					how = "error"
				}
				return true
			}
			n.Add(int64(k))
			c.touch()
			// Read again even after a short read: a read stops at a FIN
			// and returns the data before it, so the FIN, whose wakeup
			// has been used, would otherwise never be seen.
		}
	}
	for {
		_ = src.SetReadDeadline(time.Unix(0, c.lastActivity.Load()).Add(idle))
		peeked = false
		err := rc.Read(step)
		release()
		if how != "" {
			return how
		}
		if err == nil {
			continue // not reached: step returns true only with how set
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if time.Since(time.Unix(0, c.lastActivity.Load())) >= idle {
				return "idle"
			}
			continue // the other direction was active: re-arm
		}
		return "error" // closed by abort, or another failure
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
