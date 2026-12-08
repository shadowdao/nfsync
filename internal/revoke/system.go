package revoke

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"golang.org/x/sys/unix"
)

// withNetNS runs f on an OS thread switched into the network namespace fd
// (0: run f directly). Sockets created in f stay in that namespace.
func withNetNS(fd int, f func() error) error {
	if fd == 0 {
		return f()
	}
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// If restoring fails the thread stays locked and dies with the
		// goroutine instead of returning to the pool in the wrong netns.
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("setns: %w", err)
			return
		}
		ferr := f()
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
			errc <- fmt.Errorf("restore netns: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- ferr
	}()
	return <-errc
}

func localAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// ownInodes lists the inodes of the sockets this process holds open
// (/proc/self/fd links "socket:[N]").
func ownInodes() (map[uint32]bool, error) {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	for _, e := range ents {
		l, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil {
			continue // closed meanwhile
		}
		if s, ok := strings.CutPrefix(l, "socket:["); ok {
			if n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 32); err == nil {
				out[uint32(n)] = true
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// conntrack (ctnetlink via github.com/ti-mo/conntrack)

type ctConn struct{ c *conntrack.Conn }

func openConntrack() (Conntrack, error) {
	c, err := conntrack.Dial(nil)
	if err != nil {
		return nil, err
	}
	return &ctConn{c}, nil
}

func probeConntrack() error {
	c, err := conntrack.Dial(nil)
	if err != nil {
		return fmt.Errorf("ctnetlink: %w", err)
	}
	defer c.Close()
	if _, err := c.StatsGlobal(); err != nil {
		return fmt.Errorf("ctnetlink: %w", err)
	}
	return nil
}

func (c *ctConn) Close() error { return c.c.Close() }

func (c *ctConn) Dump() ([]Flow, error) {
	fs, err := c.c.Dump(nil)
	if err != nil {
		return nil, err
	}
	out := make([]Flow, 0, len(fs))
	for _, f := range fs {
		o, r := f.TupleOrig, f.TupleReply
		out = append(out, Flow{
			Proto:    o.Proto.Protocol,
			OrigSrc:  netip.AddrPortFrom(o.IP.SourceAddress, o.Proto.SourcePort),
			OrigDst:  netip.AddrPortFrom(o.IP.DestinationAddress, o.Proto.DestinationPort),
			ReplySrc: netip.AddrPortFrom(r.IP.SourceAddress, r.Proto.SourcePort),
			ReplyDst: netip.AddrPortFrom(r.IP.DestinationAddress, r.Proto.DestinationPort),
			Zone:     f.Zone,
		})
	}
	return out, nil
}

func (c *ctConn) Delete(f Flow) error {
	tuple := func(src, dst netip.AddrPort) conntrack.Tuple {
		return conntrack.Tuple{
			IP:    conntrack.IPTuple{SourceAddress: src.Addr(), DestinationAddress: dst.Addr()},
			Proto: conntrack.ProtoTuple{Protocol: f.Proto, SourcePort: src.Port(), DestinationPort: dst.Port()},
		}
	}
	err := c.c.Delete(conntrack.Flow{
		TupleOrig:  tuple(f.OrigSrc, f.OrigDst),
		TupleReply: tuple(f.ReplySrc, f.ReplyDst),
		Zone:       f.Zone,
	})
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %v", errGone, err)
	}
	return err
}

// ---------------------------------------------------------------------------
// sock_diag (NETLINK_SOCK_DIAG, inet_diag_req_v2 / inet_diag_msg)

const (
	sizeofSockID     = 48
	sizeofReqV2      = 8 + sizeofSockID
	sizeofDiagMsg    = 4 + sizeofSockID + 20
	inetDiagNoCookie = ^uint32(0)
	allStates        = ^uint32(0)
)

type sockDiag struct{ c *netlink.Conn }

func openSockDiag() (Sockets, error) {
	c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return nil, err
	}
	return &sockDiag{c}, nil
}

func (d *sockDiag) Close() error { return d.c.Close() }

// marshalReq encodes struct inet_diag_req_v2.
func marshalReq(family, proto uint8, states uint32, s *Socket) []byte {
	b := make([]byte, sizeofReqV2)
	b[0], b[1] = family, proto
	binary.NativeEndian.PutUint32(b[4:], states)
	if s != nil {
		id := b[8:]
		binary.BigEndian.PutUint16(id[0:], s.Local.Port())
		binary.BigEndian.PutUint16(id[2:], s.Remote.Port())
		putAddr(id[4:20], family, s.Local.Addr())
		putAddr(id[20:36], family, s.Remote.Addr())
		binary.NativeEndian.PutUint32(id[36:], s.IfIdx)
		binary.NativeEndian.PutUint32(id[40:], s.Cookie[0])
		binary.NativeEndian.PutUint32(id[44:], s.Cookie[1])
	}
	return b
}

func putAddr(dst []byte, family uint8, a netip.Addr) {
	if family == unix.AF_INET {
		v := a.Unmap().As4()
		copy(dst, v[:])
		return
	}
	v := a.As16()
	copy(dst, v[:])
}

// parseDiagMsg decodes struct inet_diag_msg.
func parseDiagMsg(b []byte, proto uint8) (Socket, error) {
	if len(b) < sizeofDiagMsg {
		return Socket{}, fmt.Errorf("short inet_diag_msg (%d bytes)", len(b))
	}
	s := Socket{Family: b[0], State: b[1], Proto: proto}
	id := b[4:]
	addr := func(raw []byte) netip.Addr {
		if s.Family == unix.AF_INET {
			return netip.AddrFrom4([4]byte(raw[:4]))
		}
		return netip.AddrFrom16([16]byte(raw[:16]))
	}
	s.Local = netip.AddrPortFrom(addr(id[4:20]), binary.BigEndian.Uint16(id[0:]))
	s.Remote = netip.AddrPortFrom(addr(id[20:36]), binary.BigEndian.Uint16(id[2:]))
	s.IfIdx = binary.NativeEndian.Uint32(id[36:])
	s.Cookie = [2]uint32{binary.NativeEndian.Uint32(id[40:]), binary.NativeEndian.Uint32(id[44:])}
	s.Inode = binary.NativeEndian.Uint32(b[4+sizeofSockID+16:])
	return s, nil
}

func (d *sockDiag) Dump() ([]Socket, error) {
	var out []Socket
	for _, fam := range []uint8{unix.AF_INET, unix.AF_INET6} {
		msgs, err := d.c.Execute(netlink.Message{
			Header: netlink.Header{Type: unix.SOCK_DIAG_BY_FAMILY, Flags: netlink.Request | netlink.Dump},
			Data:   marshalReq(fam, unix.IPPROTO_TCP, allStates, nil),
		})
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			s, err := parseDiagMsg(m.Data, ProtoTCP)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
	return out, nil
}

func (d *sockDiag) Destroy(s Socket) error {
	_, err := d.c.Execute(netlink.Message{
		Header: netlink.Header{Type: unix.SOCK_DESTROY, Flags: netlink.Request | netlink.Acknowledge},
		Data:   marshalReq(s.Family, s.Proto, allStates, &s),
	})
	if errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("%w: %v", errGone, err)
	}
	return err
}

// probeSockDestroy checks SOCK_DESTROY on a throwaway loopback connection
// of our own: it must succeed and abort the socket. EOPNOTSUPP means the
// kernel lacks CONFIG_INET_DIAG_DESTROY; EPERM means no CAP_NET_ADMIN.
func probeSockDestroy() error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("probe listener: %w", err)
	}
	defer ln.Close()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("probe dial: %w", err)
	}
	defer c.Close()
	if srv, err := ln.Accept(); err == nil {
		defer srv.Close()
	}
	d, err := openSockDiag()
	if err != nil {
		return fmt.Errorf("sock_diag: %w", err)
	}
	defer d.Close()
	l := c.LocalAddr().(*net.TCPAddr).AddrPort()
	r := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	err = d.Destroy(Socket{Family: unix.AF_INET, Proto: ProtoTCP, Local: l, Remote: r,
		Cookie: [2]uint32{inetDiagNoCookie, inetDiagNoCookie}})
	switch {
	case errors.Is(err, unix.EOPNOTSUPP):
		return fmt.Errorf("SOCK_DESTROY not supported by the kernel (CONFIG_INET_DIAG_DESTROY): %w", err)
	case errors.Is(err, unix.EPERM):
		return fmt.Errorf("SOCK_DESTROY not permitted (needs CAP_NET_ADMIN): %w", err)
	case err != nil:
		return fmt.Errorf("SOCK_DESTROY: %w", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return errors.New("SOCK_DESTROY returned success but the probe socket was not aborted")
	}
	return nil
}
