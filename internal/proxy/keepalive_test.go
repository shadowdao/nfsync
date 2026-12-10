package proxy

import (
	"net"
	"syscall"
	"testing"
)

// Accepted connections get the client keepalive (60 s, 15 s, 4) whether
// they inherit it from the listener or Go's accept overwrote it, as it does
// on listeners net.FileListener makes in an upgrade.
func TestClientKeepAlive(t *testing.T) {
	for _, tc := range []struct {
		name string
		file bool
		want int32
	}{
		{"own listener", false, kaInherited},
		{"inherited socket", true, kaPerConn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lc := net.ListenConfig{KeepAlive: -1}
			ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if tc.file {
				f, err := ln.(*net.TCPListener).File()
				if err != nil {
					t.Fatal(err)
				}
				fl, err := net.FileListener(f)
				f.Close()
				if err != nil {
					t.Fatal(err)
				}
				defer fl.Close()
				ln = fl
			}
			prepareListener(ln)
			s := &socket{ln: ln}
			for i := range 2 {
				cl, err := net.Dial("tcp4", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				c, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				s.keepAlive(c.(*net.TCPConn))
				if got := s.ka.Load(); got != tc.want {
					t.Fatalf("conn %d: ka = %d, want %d", i, got, tc.want)
				}
				rc, _ := c.(*net.TCPConn).SyscallConn()
				_ = rc.Control(func(fd uintptr) {
					for _, o := range []struct {
						lvl, opt, want int
						name           string
					}{
						{syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1, "SO_KEEPALIVE"},
						{syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, kaIdle, "TCP_KEEPIDLE"},
						{syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, kaInterval, "TCP_KEEPINTVL"},
						{syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, kaCount, "TCP_KEEPCNT"},
					} {
						if v, err := syscall.GetsockoptInt(int(fd), o.lvl, o.opt); err != nil || v != o.want {
							t.Errorf("conn %d: %s = %d (%v), want %d", i, o.name, v, err, o.want)
						}
					}
				})
			}
		})
	}
}
