// Package droplog receives the packets that nfsync's drop-log rules send to
// an NFLOG group (`log group N`, see render.DropLog) and turns them into
// events: which rule dropped the packet (from the log prefix), and the
// packet's addresses, protocol and ports (from its first bytes).
//
// It speaks the nfnetlink_log protocol over a NETLINK_NETFILTER socket
// with github.com/mdlayher/netlink; no cgo, no libnetfilter_log. Binding a
// group needs CAP_NET_ADMIN, and only one socket can bind a group.
package droplog

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_log protocol constants (linux/netfilter/nfnetlink_log.h).
const (
	subsysULOG = 4 // NFNL_SUBSYS_ULOG

	msgPacket = 0 // NFULNL_MSG_PACKET
	msgConfig = 1 // NFULNL_MSG_CONFIG

	attrPacketHdr   = 1  // NFULA_PACKET_HDR
	attrTimestamp   = 3  // NFULA_TIMESTAMP
	attrIfindexIn   = 4  // NFULA_IFINDEX_INDEV
	attrPayload     = 9  // NFULA_PAYLOAD
	attrPrefix      = 10 // NFULA_PREFIX
	cfgAttrCmd      = 1  // NFULA_CFG_CMD
	cfgAttrMode     = 2  // NFULA_CFG_MODE
	cfgAttrTimeout  = 4  // NFULA_CFG_TIMEOUT (1/100 s)
	cfgCmdBind      = 1  // NFULNL_CFG_CMD_BIND
	copyPacket      = 2  // NFULNL_COPY_PACKET
	flushTimeoutCS  = 10 // deliver queued packets after 100ms
	defaultCopySize = 128
)

// Event is one logged (dropped) packet.
type Event struct {
	Time   time.Time
	Prefix string // the full NFLOG prefix
	// Rule is the dropping rule's comment ("policy:web deny abuse",
	// "default_inbound:drop"), i.e. Prefix without the nfsync marker.
	Rule string
	// Policy is the policy name for policy rules, "" otherwise.
	Policy string
	// Reason is the rest of the rule comment after the policy name:
	// "deny <list>", "default drop", "failed closed", ...
	Reason   string
	InIf     string
	Src, Dst netip.Addr
	Proto    string // "tcp", "udp", "icmp", "icmpv6" or the protocol number
	SPort    uint16 // tcp/udp only, 0 when not known
	DPort    uint16
}

// Options configure a Listener.
type Options struct {
	Group uint16
	// Marker is the prefix start that identifies nfsync's rules
	// (render.DropLogPrefix). Packets without it are ignored.
	Marker string
	// CopySize is how many bytes of each packet are copied (default 128).
	CopySize uint32
	// NetNS, if non-zero, is a network namespace fd to listen in (tests).
	NetNS int
}

// Listener is a bound NFLOG group.
type Listener struct {
	o    Options
	conn *netlink.Conn
	once sync.Once

	ifMu  sync.Mutex
	names map[uint32]string
}

// Listen binds the NFLOG group. It fails with a clear error if the group is
// already bound by another process (EBUSY) or the caller lacks CAP_NET_ADMIN.
func Listen(o Options) (*Listener, error) {
	if o.CopySize == 0 {
		o.CopySize = defaultCopySize
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: o.NetNS})
	if err != nil {
		return nil, fmt.Errorf("nflog: open netlink socket: %w", err)
	}
	l := &Listener{o: o, conn: conn, names: map[uint32]string{}}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, o.CopySize)
	mode[4] = copyPacket
	timeout := binary.BigEndian.AppendUint32(nil, flushTimeoutCS)
	for _, attrs := range [][]netlink.Attribute{
		{{Type: cfgAttrCmd, Data: []byte{cfgCmdBind}}},
		{{Type: cfgAttrMode, Data: mode}, {Type: cfgAttrTimeout, Data: timeout}},
	} {
		if err := l.config(attrs); err != nil {
			conn.Close()
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EBUSY) {
				// The kernel answers EPERM both without CAP_NET_ADMIN and
				// when another socket holds the group.
				return nil, fmt.Errorf("nflog group %d: bind refused: the group is already in use by another process (ulogd, another agent; choose another log.drops.nflog_group), or the agent lacks CAP_NET_ADMIN: %w", o.Group, err)
			}
			return nil, fmt.Errorf("nflog group %d: %w", o.Group, err)
		}
	}
	return l, nil
}

// config sends one NFULNL_MSG_CONFIG request for the group and waits for the ack.
func (l *Listener) config(attrs []netlink.Attribute) error {
	ad, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return err
	}
	data := append(nfgenmsg(unix.AF_UNSPEC, l.o.Group), ad...)
	_, err = l.conn.Execute(netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(subsysULOG<<8 | msgConfig),
			Flags: netlink.Request | netlink.Acknowledge,
		},
		Data: data,
	})
	return err
}

func nfgenmsg(family uint8, resID uint16) []byte {
	b := []byte{family, 0 /* NFNETLINK_V0 */, 0, 0}
	binary.BigEndian.PutUint16(b[2:], resID)
	return b
}

// Close closes the socket, which also unbinds the group (the kernel drops
// the binding with the socket). No unbind request is sent: Run may be
// blocked in Receive on the same socket, and the request's acknowledgement
// would race with it. Run returns afterwards.
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() { err = l.conn.Close() })
	return err
}

// Run receives packets until ctx is done or the socket is closed, calling
// handle for every packet carrying the marker. Receive-buffer overruns
// (ENOBUFS: packets lost because the agent fell behind) are reported to
// lost and do not stop the loop.
func (l *Listener) Run(ctx context.Context, handle func(Event), lost func(error)) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		msgs, err := l.conn.Receive()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, unix.ENOBUFS) {
				if lost != nil {
					lost(err)
				}
				continue
			}
			return fmt.Errorf("nflog: receive: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Type != netlink.HeaderType(subsysULOG<<8|msgPacket) || len(m.Data) < 4 {
				continue
			}
			ev, ok := l.parse(m.Data)
			if ok {
				handle(ev)
			}
		}
	}
}

// parse decodes one NFULNL_MSG_PACKET body (nfgenmsg + attributes).
func (l *Listener) parse(data []byte) (Event, bool) {
	ev, ok := Parse(data, l.o.Marker)
	if ok && ev.InIf != "" {
		if idx, err := strconv.ParseUint(ev.InIf, 10, 32); err == nil {
			ev.InIf = l.ifName(uint32(idx))
		}
	}
	return ev, ok
}

// ifName resolves an interface index, caching the result.
func (l *Listener) ifName(idx uint32) string {
	l.ifMu.Lock()
	defer l.ifMu.Unlock()
	if n, ok := l.names[idx]; ok {
		return n
	}
	n := strconv.FormatUint(uint64(idx), 10)
	if ifi, err := net.InterfaceByIndex(int(idx)); err == nil {
		n = ifi.Name
	}
	if len(l.names) < 4096 {
		l.names[idx] = n
	}
	return n
}

// Parse decodes an NFULNL_MSG_PACKET body (nfgenmsg header plus
// attributes). Packets whose prefix doesn't start with marker are ignored
// (ok == false). Interface indexes are left as numbers in InIf; Listener
// resolves them to names.
func Parse(data []byte, marker string) (Event, bool) {
	var ev Event
	if len(data) < 4 {
		return ev, false
	}
	family := data[0]
	ad, err := netlink.NewAttributeDecoder(data[4:])
	if err != nil {
		return ev, false
	}
	var payload []byte
	var inIf uint32
	for ad.Next() {
		b := ad.Bytes()
		switch ad.Type() {
		case attrPrefix:
			ev.Prefix = strings.TrimRight(string(b), "\x00")
		case attrPayload:
			payload = b
		case attrIfindexIn:
			if len(b) >= 4 {
				inIf = binary.BigEndian.Uint32(b)
			}
		case attrTimestamp:
			if len(b) >= 16 {
				sec := int64(binary.BigEndian.Uint64(b))
				usec := int64(binary.BigEndian.Uint64(b[8:]))
				ev.Time = time.Unix(sec, usec*1000)
			}
		}
	}
	if ad.Err() != nil || !strings.HasPrefix(ev.Prefix, marker) {
		return ev, false
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	ev.Rule = strings.TrimPrefix(ev.Prefix, marker)
	if rest, ok := strings.CutPrefix(ev.Rule, "policy:"); ok {
		ev.Policy, ev.Reason, _ = strings.Cut(rest, " ")
	}
	if inIf != 0 {
		ev.InIf = strconv.FormatUint(uint64(inIf), 10)
	}
	parsePacket(&ev, family, payload)
	return ev, true
}

// parsePacket fills addresses, protocol and ports from the start of an
// IPv4 or IPv6 packet. Truncated or unusual packets leave fields zero.
func parsePacket(ev *Event, family uint8, p []byte) {
	var proto uint8
	var l4 []byte
	switch {
	case family == unix.AF_INET || (family != unix.AF_INET6 && len(p) > 0 && p[0]>>4 == 4):
		if len(p) < 20 || p[0]>>4 != 4 {
			return
		}
		ihl := int(p[0]&0x0f) * 4
		ev.Src = netip.AddrFrom4([4]byte(p[12:16]))
		ev.Dst = netip.AddrFrom4([4]byte(p[16:20]))
		proto = p[9]
		fragOff := binary.BigEndian.Uint16(p[6:8]) & 0x1fff
		if ihl >= 20 && len(p) > ihl && fragOff == 0 {
			l4 = p[ihl:]
		}
	case family == unix.AF_INET6 || (len(p) > 0 && p[0]>>4 == 6):
		if len(p) < 40 || p[0]>>4 != 6 {
			return
		}
		ev.Src = netip.AddrFrom16([16]byte(p[8:24]))
		ev.Dst = netip.AddrFrom16([16]byte(p[24:40]))
		proto = p[6]
		rest := p[40:]
		for range 8 { // extension headers
			switch proto {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				if len(rest) < 8 {
					rest = nil
					break
				}
				n := (int(rest[1]) + 1) * 8
				proto = rest[0]
				if len(rest) < n {
					rest = nil
					break
				}
				rest = rest[n:]
				continue
			case 44: // fragment
				if len(rest) < 8 {
					rest = nil
					break
				}
				proto = rest[0]
				if binary.BigEndian.Uint16(rest[2:4])&0xfff8 != 0 {
					rest = nil // not the first fragment: no L4 header
					break
				}
				rest = rest[8:]
				continue
			}
			break
		}
		l4 = rest
	default:
		return
	}
	switch proto {
	case unix.IPPROTO_TCP:
		ev.Proto = "tcp"
	case unix.IPPROTO_UDP:
		ev.Proto = "udp"
	case unix.IPPROTO_ICMP:
		ev.Proto = "icmp"
	case unix.IPPROTO_ICMPV6:
		ev.Proto = "icmpv6"
	default:
		ev.Proto = strconv.Itoa(int(proto))
	}
	if (proto == unix.IPPROTO_TCP || proto == unix.IPPROTO_UDP) && len(l4) >= 4 {
		ev.SPort = binary.BigEndian.Uint16(l4[0:2])
		ev.DPort = binary.BigEndian.Uint16(l4[2:4])
	}
}
