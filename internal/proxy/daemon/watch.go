package daemon

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// watcher reports possible changes in a directory: an inotify watch for
// renames and writes, plus a poll every interval (inotify can miss events,
// and the directory may not exist yet or may be recreated). Consumers
// re-check the files on every signal; signals are coalesced.
type watcher struct {
	dir      string
	interval time.Duration
	C        chan struct{}
}

func newWatcher(dir string, interval time.Duration) *watcher {
	return &watcher{dir: dir, interval: interval, C: make(chan struct{}, 1)}
}

func (w *watcher) signal() {
	select {
	case w.C <- struct{}{}:
	default:
	}
}

// run watches until ctx is done.
func (w *watcher) run(ctx context.Context) {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	var ino *inotify
	defer func() {
		if ino != nil {
			ino.close()
		}
	}()
	w.signal()
	for {
		if ino == nil || ino.dead() {
			if ino != nil {
				ino.close()
				ino = nil
			}
			if i, err := newInotify(w.dir, w.signal); err == nil {
				ino = i
				w.signal() // the directory may have appeared just now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.signal()
		}
	}
}

// inotify watches one directory for IN_MOVED_TO, IN_CLOSE_WRITE and the
// directory's own removal.
type inotify struct {
	f    *os.File
	done chan struct{}
}

func newInotify(dir string, notify func()) (*inotify, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	mask := uint32(syscall.IN_MOVED_TO | syscall.IN_CLOSE_WRITE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF)
	if _, err := syscall.InotifyAddWatch(fd, dir, mask); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	// A non-blocking fd in an os.File uses the runtime poller, so Close
	// interrupts a pending Read.
	i := &inotify{f: os.NewFile(uintptr(fd), "inotify"), done: make(chan struct{})}
	go func() {
		defer close(i.done)
		buf := make([]byte, 64*(syscall.SizeofInotifyEvent+syscall.NAME_MAX+1))
		for {
			n, err := i.f.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrClosed) {
					return
				}
				return // treat any error as a dead watch; the poll re-creates it
			}
			selfGone := false
			for off := 0; off+syscall.SizeofInotifyEvent <= n; {
				ev := (*syscall.InotifyEvent)(unsafePointer(buf[off:]))
				if ev.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF|syscall.IN_IGNORED) != 0 {
					selfGone = true
				}
				off += syscall.SizeofInotifyEvent + int(ev.Len)
			}
			notify()
			if selfGone {
				return
			}
		}
	}()
	return i, nil
}

func (i *inotify) dead() bool {
	select {
	case <-i.done:
		return true
	default:
		return false
	}
}

func (i *inotify) close() {
	_ = i.f.Close()
	<-i.done
}
