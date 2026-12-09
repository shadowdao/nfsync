package droplog

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func packetMsg(t *testing.T, family uint8, prefix string, payload []byte, ifindex uint32) []byte {
	t.Helper()
	attrs := []netlink.Attribute{
		{Type: attrPacketHdr, Data: []byte{0x08, 0x00, 0, 0}},
		{Type: attrPrefix, Data: append([]byte(prefix), 0)},
		{Type: attrPayload, Data: payload},
	}
	if ifindex != 0 {
		attrs = append(attrs, netlink.Attribute{Type: attrIfindexIn, Data: binary.BigEndian.AppendUint32(nil, ifindex)})
	}
	b, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		t.Fatal(err)
	}
	return append(nfgenmsg(family, 2710), b...)
}

func ipv4TCP(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[9] = unix.IPPROTO_TCP
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	return p
}

func ipv6UDPWithExt(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 40+8+8)
	p[0] = 0x60
	p[6] = 0 // hop-by-hop first
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	p[40] = unix.IPPROTO_UDP // next header after hop-by-hop
	p[41] = 0                // 8 bytes
	binary.BigEndian.PutUint16(p[48:], sport)
	binary.BigEndian.PutUint16(p[50:], dport)
	return p
}

func TestParse(t *testing.T) {
	ev, ok := Parse(packetMsg(t, unix.AF_INET, "nfsync policy:web deny abuse", ipv4TCP("203.0.113.9", "10.0.0.1", 40000, 443), 3), "nfsync ")
	if !ok {
		t.Fatal("not parsed")
	}
	want := Event{Prefix: "nfsync policy:web deny abuse", Rule: "policy:web deny abuse", Policy: "web", Reason: "deny abuse",
		InIf: "3", Src: netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("10.0.0.1"), Proto: "tcp", SPort: 40000, DPort: 443}
	ev.Time = time.Time{}
	if ev != want {
		t.Fatalf("got %+v\nwant %+v", ev, want)
	}

	ev, ok = Parse(packetMsg(t, unix.AF_INET6, "nfsync default_inbound:drop", ipv6UDPWithExt("2001:db8::9", "2001:db8::1", 5353, 53), 0), "nfsync ")
	if !ok || ev.Rule != "default_inbound:drop" || ev.Policy != "" || ev.Proto != "udp" || ev.SPort != 5353 || ev.DPort != 53 ||
		ev.Src != netip.MustParseAddr("2001:db8::9") {
		t.Fatalf("ipv6: %+v %v", ev, ok)
	}

	// Foreign prefixes (another tool using the group) are ignored.
	if _, ok := Parse(packetMsg(t, unix.AF_INET, "ulogd: something", ipv4TCP("1.2.3.4", "5.6.7.8", 1, 2), 0), "nfsync "); ok {
		t.Fatal("foreign prefix accepted")
	}
	// Truncated packets keep what is known and don't panic.
	for n := 0; n <= 44; n++ {
		Parse(packetMsg(t, unix.AF_INET, "nfsync x", ipv4TCP("1.2.3.4", "5.6.7.8", 1, 2)[:min(n, 40)], 0), "nfsync ")
		Parse(packetMsg(t, unix.AF_INET6, "nfsync x", ipv6UDPWithExt("::1", "::2", 1, 2)[:min(n, 56)], 0), "nfsync ")
	}
	if _, ok := Parse([]byte{1, 2}, "nfsync "); ok {
		t.Fatal("short message accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{2, 0, 0, 0}, []byte{0x45})
	f.Fuzz(func(t *testing.T, hdr, payload []byte) {
		msg := append(append([]byte{}, hdr...), payload...)
		Parse(msg, "nfsync ")
		ev := Event{}
		parsePacket(&ev, unix.AF_INET6, payload)
		parsePacket(&ev, unix.AF_INET, payload)
	})
}

type counts struct {
	events     map[string]int
	suppressed uint64
}

func (c *counts) ObserveDropEvent(p string)       { c.events[p]++ }
func (c *counts) ObserveDropsSuppressed(n uint64) { c.suppressed += n }

func TestEmitterCap(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	c := &counts{events: map[string]int{}}
	e := &Emitter{Log: slog.New(slog.NewJSONHandler(&buf, nil)), MaxPerSecond: 3, Counter: c, Now: func() time.Time { return now }}
	ev := Event{Rule: "policy:web deny abuse", Policy: "web", Reason: "deny abuse",
		Src: netip.MustParseAddr("203.0.113.9"), Dst: netip.MustParseAddr("10.0.0.1"), Proto: "tcp", SPort: 1, DPort: 443}
	for range 10 {
		e.Handle(ev)
	}
	if c.events["web"] != 3 || c.suppressed != 7 {
		t.Fatalf("events %v suppressed %d", c.events, c.suppressed)
	}
	now = now.Add(time.Second)
	e.Handle(ev) // new second: the suppressed count is reported first
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines:\n%s", len(lines), buf.String())
	}
	var first, sup map[string]any
	json.Unmarshal([]byte(lines[0]), &first)
	json.Unmarshal([]byte(lines[3]), &sup)
	if first["event"] != "drop" || first["policy"] != "web" || first["src"] != "203.0.113.9" || first["dport"] != float64(443) {
		t.Fatalf("drop event %v", first)
	}
	if sup["event"] != "drops_suppressed" || sup["count"] != float64(7) {
		t.Fatalf("suppressed event %v", sup)
	}
}
