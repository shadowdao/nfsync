package nftables

import (
	"golang.org/x/sys/unix"

	"github.com/shadowdao/nfsync/internal/ir"
)

// Symbol tables shared by the compiler (IR -> expressions), the decoder
// (expressions -> IR) and Validate. Names are nft's.

var l4ProtoNum = map[string]byte{
	ir.TCP:    unix.IPPROTO_TCP,
	ir.UDP:    unix.IPPROTO_UDP,
	ir.ICMP:   unix.IPPROTO_ICMP,
	ir.ICMPv6: unix.IPPROTO_ICMPV6,
}

var nfProtoNum = map[ir.Family]byte{
	ir.IPv4: unix.NFPROTO_IPV4,
	ir.IPv6: unix.NFPROTO_IPV6,
}

// ctStateBits are the conntrack state bits as nft encodes them
// (NF_CT_STATE_BIT / NF_CT_STATE_INVALID_BIT / NF_CT_STATE_UNTRACKED_BIT).
// The order is the canonical order used by the decoder and Normalize.
var ctStateBits = []struct {
	name string
	bit  uint32
}{
	{"invalid", 1},
	{"established", 2},
	{"related", 4},
	{"new", 8},
	{"untracked", 64},
}

func ctStateBit(name string) (uint32, bool) {
	for _, s := range ctStateBits {
		if s.name == name {
			return s.bit, true
		}
	}
	return 0, false
}

// icmpTypes are nft's icmp_type symbols.
var icmpTypes = map[string]byte{
	"echo-reply":              0,
	"destination-unreachable": 3,
	"source-quench":           4,
	"redirect":                5,
	"echo-request":            8,
	"router-advertisement":    9,
	"router-solicitation":     10,
	"time-exceeded":           11,
	"parameter-problem":       12,
	"timestamp-request":       13,
	"timestamp-reply":         14,
	"info-request":            15,
	"info-reply":              16,
	"address-mask-request":    17,
	"address-mask-reply":      18,
}

// icmpv6Types are nft's icmpv6_type symbols.
var icmpv6Types = map[string]byte{
	"destination-unreachable": 1,
	"packet-too-big":          2,
	"time-exceeded":           3,
	"parameter-problem":       4,
	"echo-request":            128,
	"echo-reply":              129,
	"mld-listener-query":      130,
	"mld-listener-report":     131,
	"mld-listener-done":       132,
	"nd-router-solicit":       133,
	"nd-router-advert":        134,
	"nd-neighbor-solicit":     135,
	"nd-neighbor-advert":      136,
	"nd-redirect":             137,
	"router-renumbering":      138,
	"ind-neighbor-solicit":    141,
	"ind-neighbor-advert":     142,
	"mld2-listener-report":    143,
}

// icmpTypeTable returns the symbol table for an ICMP L4 protocol.
func icmpTypeTable(l4 string) map[string]byte {
	switch l4 {
	case ir.ICMP:
		return icmpTypes
	case ir.ICMPv6:
		return icmpv6Types
	}
	return nil
}

func icmpTypeName(l4 string, v byte) (string, bool) {
	for n, t := range icmpTypeTable(l4) {
		if t == v {
			return n, true
		}
	}
	return "", false
}

// icmpFamily is the address family an ICMP protocol implies.
func icmpFamily(l4 string) ir.Family {
	switch l4 {
	case ir.ICMP:
		return ir.IPv4
	case ir.ICMPv6:
		return ir.IPv6
	}
	return 0
}

var hookNums = map[string]uint32{
	"prerouting":  unix.NF_INET_PRE_ROUTING,
	"input":       unix.NF_INET_LOCAL_IN,
	"forward":     unix.NF_INET_FORWARD,
	"output":      unix.NF_INET_LOCAL_OUT,
	"postrouting": unix.NF_INET_POST_ROUTING,
}

func hookName(n uint32) string {
	for name, v := range hookNums {
		if v == n {
			return name
		}
	}
	return ""
}
