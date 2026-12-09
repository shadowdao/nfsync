package config

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Proxy stanza defaults (decision D18).
const (
	DefaultProxyConnectTimeout = 5 * time.Second
	DefaultProxyClientTimeout  = 10 * time.Minute
	DefaultProxyServerTimeout  = 10 * time.Minute
	DefaultHealthCheckInterval = 2 * time.Second
	DefaultHealthCheckFall     = 3
	DefaultHealthCheckRise     = 2
	// MaxHealthCheckCount bounds fall and rise.
	MaxHealthCheckCount = 100
)

// hostnameRE matches a DNS name (RFC 1123 labels).
var hostnameRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// ValidName reports whether s matches NamePattern. Renderers re-check
// names they write into configuration text (defence in depth: a name that
// bypassed validation must not be able to inject syntax).
func ValidName(s string) bool { return nameRE.MatchString(s) }

// udpHint explains the UDP strategy (spec 14) in validation errors.
const udpHint = "UDP is not proxied by nfsync: put a UDP listener on the load balancer that sends straight to the " +
	"backend hosts (filtered by nftables there, or by filter policies on this host); see docs/proxy-mode.md#udp"

// ParseServerAddress splits a backend server address "host:port". host is
// an IP address (IPv6 in brackets) or a DNS name.
func ParseServerAddress(s string) (host string, port int, err error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid address %q: want host:port (IPv6 as [addr]:port)", s)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("invalid port in %q (must be 1-65535)", s)
	}
	if a, aerr := netip.ParseAddr(h); aerr == nil {
		if a.Zone() != "" {
			return "", 0, fmt.Errorf("invalid address %q: zones are not allowed", s)
		}
		if a.Is4() && strings.HasPrefix(s, "[") {
			return "", 0, fmt.Errorf("invalid address %q: brackets are for IPv6 only", s)
		}
		return a.String(), n, nil
	}
	if strings.Contains(h, ":") || !hostnameRE.MatchString(h) || len(h) > 253 {
		return "", 0, fmt.Errorf("invalid host %q in %q: must be an IP address or a DNS name", h, s)
	}
	return h, n, nil
}

// Lists returns the names of the lists a listener uses for HAProxy
// source filtering (deny lists first).
func (l Listener) Lists() []string {
	out := make([]string, 0, len(l.Deny)+len(l.Allow))
	out = append(out, l.Deny...)
	return append(out, l.Allow...)
}

// validateProxy checks the proxy stanza. used collects the lists it
// references. Errors and warnings carry JSON paths under "proxy".
func validateProxy(m *Manifest, used map[string]bool, errs *Errors) (warnings []string) {
	p := m.Proxy
	if p == nil {
		return nil
	}
	if len(p.Listeners) == 0 {
		// HAProxy refuses to start without a listener (haproxy -c exits 2).
		errs.add("proxy.listeners", "at least one listener is required", nil)
	}

	backends := map[string]int{}
	referenced := map[string]bool{}
	for i, b := range p.Backends {
		bp := joinIndex("proxy.backends", i)
		if !nameRE.MatchString(b.Name) {
			errs.addf(bp+".name", nil, "invalid backend name %q: must match %s", b.Name, NamePattern)
		} else if j, dup := backends[b.Name]; dup {
			errs.addf(bp+".name", nil, "duplicate backend name %q (also proxy.backends[%d])", b.Name, j)
		} else {
			backends[b.Name] = i
		}
		switch b.Balance {
		case "", BalanceRoundRobin, BalanceLeastConn, BalanceSource:
		default:
			errs.addf(bp+".balance", nil, "invalid balance %q: must be %q, %q or %q", b.Balance, BalanceRoundRobin, BalanceLeastConn, BalanceSource)
		}
		if len(b.Servers) == 0 {
			errs.add(bp+".servers", "at least one server is required", nil)
		}
		servers := map[string]int{}
		addrs := map[string]int{}
		for k, s := range b.Servers {
			sp := joinIndex(bp+".servers", k)
			if !nameRE.MatchString(s.Name) {
				errs.addf(sp+".name", nil, "invalid server name %q: must match %s", s.Name, NamePattern)
			} else if j, dup := servers[s.Name]; dup {
				errs.addf(sp+".name", nil, "duplicate server name %q (also %s.servers[%d])", s.Name, bp, j)
			} else {
				servers[s.Name] = k
			}
			host, port, err := ParseServerAddress(s.Address)
			if err != nil {
				errs.add(sp+".address", err.Error(), nil)
				continue
			}
			key := strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))
			if j, dup := addrs[key]; dup {
				warnings = append(warnings, fmt.Sprintf("%s.address: %s is also %s.servers[%d]", sp, s.Address, bp, j))
			}
			addrs[key] = k
		}
		if hc := b.HealthCheck; hc != nil {
			hp := bp + ".health_check"
			if hc.Interval != nil && hc.Interval.Duration < time.Millisecond {
				errs.add(hp+".interval", "must be at least 1ms", nil)
			}
			if hc.Fall < 0 || hc.Fall > MaxHealthCheckCount {
				errs.addf(hp+".fall", nil, "must be 1-%d (0 or unset: %d)", MaxHealthCheckCount, DefaultHealthCheckFall)
			}
			if hc.Rise < 0 || hc.Rise > MaxHealthCheckCount {
				errs.addf(hp+".rise", nil, "must be 1-%d (0 or unset: %d)", MaxHealthCheckCount, DefaultHealthCheckRise)
			}
		}
	}

	if t := p.Timeouts; t != nil {
		for _, f := range []struct {
			name string
			d    *Duration
		}{{"connect", t.Connect}, {"client", t.Client}, {"server", t.Server}} {
			if f.d != nil && f.d.Duration < time.Millisecond {
				errs.add("proxy.timeouts."+f.name, "must be at least 1ms", nil)
			}
		}
	}

	names := map[string]int{}
	type bound struct {
		addr netip.Addr // invalid = all IPv4
		path string
	}
	ports := map[int][]bound{}
	for i, l := range p.Listeners {
		lp := joinIndex("proxy.listeners", i)
		if !nameRE.MatchString(l.Name) {
			errs.addf(lp+".name", nil, "invalid listener name %q: must match %s", l.Name, NamePattern)
		} else if j, dup := names[l.Name]; dup {
			errs.addf(lp+".name", nil, "duplicate listener name %q (also proxy.listeners[%d])", l.Name, j)
		} else {
			names[l.Name] = i
		}

		switch l.Mode {
		case "", ProxyModeTCP:
		case ProxyModeHTTP:
			errs.add(lp+".mode", `"http" is not supported (only "tcp"): HAProxy forwards the TCP stream unchanged; terminate HTTP and TLS on the backends`, ErrNotImplemented)
		case ProxyModeUDP:
			errs.add(lp+".mode", `"udp" is not supported: `+udpHint, ErrNotImplemented)
		default:
			errs.addf(lp+".mode", nil, "invalid mode %q: must be %q", l.Mode, ProxyModeTCP)
		}

		var addr netip.Addr
		if l.Address != "" {
			a, err := netip.ParseAddr(l.Address)
			switch {
			case err != nil:
				errs.addf(lp+".address", nil, "invalid IP address %q", l.Address)
			case a.Zone() != "":
				errs.addf(lp+".address", nil, "invalid IP address %q: zones are not allowed", l.Address)
			default:
				addr = a
			}
		}
		if l.Port < 1 || l.Port > 65535 {
			errs.addf(lp+".port", nil, "invalid port %d (must be 1-65535)", l.Port)
		} else {
			for _, o := range ports[l.Port] {
				if bindOverlap(addr, o.addr) {
					errs.addf(lp+".port", nil, "port %d is also bound by %s", l.Port, o.path)
					break
				}
			}
			ports[l.Port] = append(ports[l.Port], bound{addr, lp})
		}

		if l.Backend == "" {
			errs.add(lp+".backend", "must name a backend", nil)
		} else if _, ok := backends[l.Backend]; !ok {
			errs.addf(lp+".backend", nil, "backend %q is not defined in proxy.backends", l.Backend)
		}
		referenced[l.Backend] = true

		for _, ref := range []struct {
			field string
			names []string
		}{{"allow", l.Allow}, {"deny", l.Deny}} {
			seen := map[string]bool{}
			for k, ln := range ref.names {
				rp := joinIndex(lp+"."+ref.field, k)
				if seen[ln] {
					errs.addf(rp, nil, "list %q listed twice", ln)
					continue
				}
				seen[ln] = true
				used[ln] = true
				if m.Filter == nil {
					errs.addf(rp, nil, "list %q is not defined (no filter stanza; lists live in filter.lists)", ln)
				} else if _, ok := m.Filter.Lists[ln]; !ok {
					errs.addf(rp, nil, "list %q is not defined in filter.lists", ln)
				}
			}
		}
		if l.AcceptProxy && len(l.Allow) == 0 && len(l.Deny) == 0 {
			warnings = append(warnings, lp+": accept_proxy without allow or deny lists: no client filtering "+
				"(nftables only sees the load balancer's address on this port)")
		}
		if l.Port >= 1 && l.Port <= 65535 && !tcpPortPoliced(m, l.Port) {
			warnings = append(warnings, fmt.Sprintf("%s.port: tcp port %d is not covered by a filter policy; "+
				"with default_inbound \"drop\" (the default) only safe-list sources can reach it", lp, l.Port))
		}
	}

	for i, b := range p.Backends {
		if b.Name != "" && !referenced[b.Name] {
			warnings = append(warnings, joinIndex("proxy.backends", i)+": backend is not used by any listener")
		}
	}
	return warnings
}

// bindOverlap reports whether two listener bind addresses on the same port
// conflict. The zero Addr is the default bind (all IPv4 addresses); "::"
// binds all IPv6 and IPv4 addresses.
func bindOverlap(a, b netip.Addr) bool {
	wild4 := func(x netip.Addr) bool { return !x.IsValid() || (x.Is4() && x.IsUnspecified()) }
	wild6 := func(x netip.Addr) bool { return x.Is6() && x.IsUnspecified() }
	switch {
	case wild6(a) || wild6(b):
		return true
	case wild4(a):
		return !b.IsValid() || b.Is4() || b.Is4In6()
	case wild4(b):
		return a.Is4() || a.Is4In6()
	}
	return a == b
}

func tcpPortPoliced(m *Manifest, port int) bool {
	if m.Filter == nil {
		return false
	}
	for _, p := range m.Filter.Policies {
		for _, r := range p.Ports.TCP {
			if int(r.From) <= port && port <= int(r.To) {
				return true
			}
		}
	}
	return false
}
