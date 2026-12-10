package config

import (
	"encoding/hex"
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
	// DefaultProxyHeaderTimeout is timeouts.proxy_header.
	DefaultProxyHeaderTimeout = 3 * time.Second
	// DefaultResolveInterval is the stanza's resolve_interval;
	// MinResolveInterval its lower bound.
	DefaultResolveInterval = 30 * time.Second
	MinResolveInterval     = time.Second
	// MaxHealthCheckCount bounds fall and rise.
	MaxHealthCheckCount = 100
	// DefaultQueueTimeout, DefaultClientHelloTimeout and DefaultUDPTimeout
	// are timeouts.queue, client_hello and udp.
	DefaultQueueTimeout       = 5 * time.Second
	DefaultClientHelloTimeout = 5 * time.Second
	DefaultUDPTimeout         = 30 * time.Second
	// DefaultRatePeriod is per_client.rate_period; MaxRatePeriod its bound.
	DefaultRatePeriod = 10 * time.Second
	MaxRatePeriod     = time.Hour
	// MaxServerWeight bounds a server's weight.
	MaxServerWeight = 256
	// MaxCheckSend and MaxCheckExpect bound health check payloads (bytes).
	MaxCheckSend   = 1024
	MaxCheckExpect = 256
)

// sniPatternRE matches a route's server name: a DNS name, optionally
// "*." followed by one.
var sniPatternRE = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)*$`)

// httpPathRE matches a health check request path: printable ASCII without
// spaces, starting with "/".
var httpPathRE = regexp.MustCompile(`^/[!-~]*$`)

// CheckPayload returns a health check's send or expect bytes from the text
// or hex field (at most one is set).
func CheckPayload(text, hexText string) ([]byte, error) {
	if hexText != "" {
		return hex.DecodeString(hexText)
	}
	return []byte(text), nil
}

// hostnameRE matches a DNS name (RFC 1123 labels).
var hostnameRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$`)

// ValidName reports whether s matches NamePattern. Renderers re-check
// names they write into configuration text (defence in depth: a name that
// bypassed validation must not be able to inject syntax).
func ValidName(s string) bool { return nameRE.MatchString(s) }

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

// Lists returns the names of the lists a listener uses for source
// filtering in the proxy (deny lists first).
func (l Listener) Lists() []string {
	out := make([]string, 0, len(l.Deny)+len(l.Allow))
	out = append(out, l.Deny...)
	return append(out, l.Allow...)
}

// Filtered reports whether the proxy evaluates allow/deny lists on l.
func (l Listener) Filtered() bool { return len(l.Allow)+len(l.Deny) > 0 }

// validateProxy checks the proxy stanza. used collects the lists it
// references. Errors and warnings carry JSON paths under "proxy". Backend
// server DNS names are checked for syntax only: the proxy resolves them.
func validateProxy(m *Manifest, opts ValidateOptions, used map[string]bool, errs *Errors) (warnings []string) {
	p := m.Proxy
	if p == nil {
		return nil
	}
	if len(p.Listeners) == 0 {
		// A stanza without listeners serves nothing; it is almost certainly
		// a mistake.
		errs.add("proxy.listeners", "at least one listener is required", nil)
	}

	// The protocol of each backend, from the listeners that use it.
	udpBackend, tcpBackend := map[string]bool{}, map[string]bool{}
	for _, l := range p.Listeners {
		names := []string{l.Backend}
		for _, r := range l.Routes {
			names = append(names, r.Backend)
		}
		for _, n := range names {
			if l.Mode == ProxyModeUDP {
				udpBackend[n] = true
			} else {
				tcpBackend[n] = true
			}
		}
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
			if a, aerr := netip.ParseAddr(host); aerr == nil && a.IsUnspecified() {
				errs.addf(sp+".address", nil, "invalid address %q: the unspecified address is not a server", s.Address)
				continue
			}
			key := strings.ToLower(net.JoinHostPort(host, strconv.Itoa(port)))
			if j, dup := addrs[key]; dup {
				warnings = append(warnings, fmt.Sprintf("%s.address: %s is also %s.servers[%d]", sp, s.Address, bp, j))
			}
			addrs[key] = k
		}
		validateServerSettings(b, bp, errs, &warnings)
		isUDP := udpBackend[b.Name]
		if isUDP && tcpBackend[b.Name] {
			errs.add(bp, "used by both tcp and udp listeners: a backend serves one protocol (define one backend per protocol)", nil)
		}
		if isUDP && b.HealthCheck == nil {
			errs.add(bp+".health_check", "required on a backend of udp listeners (a TCP connect check would test a different service): "+
				`set type "udp" with send, a "tcp" or "http" check (with port if needed), or enabled: false`, nil)
		}
		if hc := b.HealthCheck; hc != nil {
			validateHealthCheck(hc, bp+".health_check", isUDP, errs)
		}
	}

	if t := p.Timeouts; t != nil {
		for _, f := range []struct {
			name string
			d    *Duration
		}{{"connect", t.Connect}, {"client", t.Client}, {"server", t.Server}, {"proxy_header", t.ProxyHeader},
			{"queue", t.Queue}, {"client_hello", t.ClientHello}, {"udp", t.UDP}} {
			if f.d != nil && f.d.Duration < time.Millisecond {
				errs.add("proxy.timeouts."+f.name, "must be at least 1ms", nil)
			}
		}
	}
	if d := p.ResolveInterval; d != nil && d.Duration < MinResolveInterval {
		errs.addf("proxy.resolve_interval", nil, "must be at least %s", MinResolveInterval)
	}

	names := map[string]int{}
	type bound struct {
		addr netip.Addr // invalid = all IPv4
		path string
	}
	type portKey struct {
		udp  bool
		port int
	}
	ports := map[portKey][]bound{}
	for i, l := range p.Listeners {
		lp := joinIndex("proxy.listeners", i)
		if !nameRE.MatchString(l.Name) {
			errs.addf(lp+".name", nil, "invalid listener name %q: must match %s", l.Name, NamePattern)
		} else if j, dup := names[l.Name]; dup {
			errs.addf(lp+".name", nil, "duplicate listener name %q (also proxy.listeners[%d])", l.Name, j)
		} else {
			names[l.Name] = i
		}

		isUDP := l.Mode == ProxyModeUDP
		switch l.Mode {
		case "", ProxyModeTCP, ProxyModeUDP:
		case ProxyModeHTTP:
			errs.add(lp+".mode", `"http" is not supported (only "tcp" and "udp"): the proxy forwards the TCP stream unchanged; terminate HTTP and TLS on the backends`, ErrNotImplemented)
		default:
			errs.addf(lp+".mode", nil, "invalid mode %q: must be %q or %q", l.Mode, ProxyModeTCP, ProxyModeUDP)
		}
		if isUDP && l.AcceptProxy {
			errs.add(lp+".accept_proxy", "not valid on a udp listener (load balancers send no PROXY header with UDP; NLB preserves the client address instead)", nil)
		}
		if isUDP && len(l.Routes) > 0 {
			errs.add(lp+".routes", "not valid on a udp listener (routes read the TLS server name of a TCP connection)", nil)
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
			pk := portKey{isUDP, l.Port}
			for _, o := range ports[pk] {
				if bindOverlap(addr, o.addr) {
					errs.addf(lp+".port", nil, "port %d is also bound by %s", l.Port, o.path)
					break
				}
			}
			ports[pk] = append(ports[pk], bound{addr, lp})
		}

		switch {
		case l.Backend == "" && len(l.Routes) == 0:
			errs.add(lp+".backend", "must name a backend", nil)
		case l.Backend != "":
			if _, ok := backends[l.Backend]; !ok {
				errs.addf(lp+".backend", nil, "backend %q is not defined in proxy.backends", l.Backend)
			}
			referenced[l.Backend] = true
		}
		validateRoutes(l, lp, backends, referenced, errs)
		validatePerClient(l.PerClient, lp+".per_client", errs)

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
		validateListenerPolicy(l, lp, opts, errs, &warnings)
		if l.AcceptProxy && !l.Filtered() {
			warnings = append(warnings, lp+": accept_proxy without allow or deny lists: no client filtering "+
				"(nftables only sees the load balancer's address on this port)")
		}
		if l.Port >= 1 && l.Port <= 65535 && !portPoliced(m, isUDP, l.Port) {
			proto := "tcp"
			if isUDP {
				proto = "udp"
			}
			warnings = append(warnings, fmt.Sprintf("%s.port: %s port %d is not covered by a filter policy; "+
				"with default_inbound \"drop\" (the default) only safe-list sources can reach it", lp, proto, l.Port))
		}
	}

	for i, b := range p.Backends {
		if b.Name != "" && !referenced[b.Name] {
			warnings = append(warnings, joinIndex("proxy.backends", i)+": backend is not used by any listener")
		}
	}
	return warnings
}

// validateListenerPolicy checks a listener's max_connections and the
// policy-like settings (on_failure, max_staleness, revocation), which are
// only valid on listeners whose lists the proxy evaluates.
func validateListenerPolicy(l Listener, lp string, opts ValidateOptions, errs *Errors, warnings *[]string) {
	if l.MaxConnections < 0 {
		errs.add(lp+".max_connections", "must not be negative (0 or unset: unlimited)", nil)
	}
	const needLists = "only valid on a listener with allow or deny lists (the proxy evaluates nothing else)"
	if l.OnFailure != "" && !l.Filtered() {
		errs.add(lp+".on_failure", needLists, nil)
	} else {
		switch l.OnFailure {
		case "", FailClosed, FailClosedNew:
		case FailOpen:
			if opts.AllowFailOpen {
				*warnings = append(*warnings, lp+".on_failure: fail-open requested; honored only by agents with allow_fail_open: true")
			} else {
				errs.add(lp+".on_failure", `"open" requested but the agent does not permit fail-open (local allow_fail_open is false)`, ErrLocalOnly)
			}
		default:
			errs.addf(lp+".on_failure", nil, "invalid value %q: must be %q, %q or %q", l.OnFailure, FailClosed, FailClosedNew, FailOpen)
		}
	}
	if l.MaxStaleness != nil {
		switch {
		case !l.Filtered():
			errs.add(lp+".max_staleness", needLists, nil)
		case l.MaxStaleness.Duration <= 0:
			errs.add(lp+".max_staleness", "must be a positive duration", nil)
		}
	}
	if rv := l.Revocation; rv != nil {
		if !l.Filtered() {
			errs.add(lp+".revocation", needLists, nil)
		}
		if len(rv.Methods) > 0 {
			errs.add(lp+".revocation.methods", "not allowed on proxy listeners: the proxy closes its own connections "+
				"(use drop_established and max_kills; the agent's local revocation.methods can forbid it with \"proxy\")", nil)
		}
		if rv.MaxKills < 0 {
			errs.add(lp+".revocation.max_kills", "must not be negative", nil)
		}
	}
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

func portPoliced(m *Manifest, udp bool, port int) bool {
	if m.Filter == nil {
		return false
	}
	for _, p := range m.Filter.Policies {
		ranges := p.Ports.TCP
		if udp {
			ranges = p.Ports.UDP
		}
		for _, r := range ranges {
			if int(r.From) <= port && port <= int(r.To) {
				return true
			}
		}
	}
	return false
}

// validateServerSettings checks the servers' weight, backup and
// max_connections and the backend's slow_start.
func validateServerSettings(b Backend, bp string, errs *Errors, warnings *[]string) {
	active := 0
	for k, s := range b.Servers {
		sp := joinIndex(bp+".servers", k)
		w := 1
		if s.Weight != nil {
			w = *s.Weight
			if w < 0 || w > MaxServerWeight {
				errs.addf(sp+".weight", nil, "must be 0-%d (unset: 1)", MaxServerWeight)
			}
		}
		if s.MaxConnections < 0 {
			errs.add(sp+".max_connections", "must not be negative (0 or unset: unlimited)", nil)
		}
		if !s.Backup && w > 0 {
			active++
		}
	}
	if len(b.Servers) > 0 && active == 0 {
		*warnings = append(*warnings, bp+".servers: no server takes connections normally (every one is a backup or has weight 0)")
	}
	if d := b.SlowStart; d != nil {
		switch {
		case d.Duration < 0:
			errs.add(bp+".slow_start", "must not be negative", nil)
		case d.Duration > 0 && b.Balance == BalanceSource:
			*warnings = append(*warnings, bp+".slow_start: not used with balance \"source\" (clients keep their server)")
		}
	}
}

// validateHealthCheck checks a backend's health_check; udp is set on
// backends of UDP listeners.
func validateHealthCheck(hc *HealthCheck, hp string, udp bool, errs *Errors) {
	if hc.Interval != nil && hc.Interval.Duration < time.Millisecond {
		errs.add(hp+".interval", "must be at least 1ms", nil)
	}
	if hc.Fall < 0 || hc.Fall > MaxHealthCheckCount {
		errs.addf(hp+".fall", nil, "must be 1-%d (0 or unset: %d)", MaxHealthCheckCount, DefaultHealthCheckFall)
	}
	if hc.Rise < 0 || hc.Rise > MaxHealthCheckCount {
		errs.addf(hp+".rise", nil, "must be 1-%d (0 or unset: %d)", MaxHealthCheckCount, DefaultHealthCheckRise)
	}
	if hc.Port < 0 || hc.Port > 65535 {
		errs.add(hp+".port", "must be 1-65535 (0 or unset: the server's port)", nil)
	}
	typ := hc.Type
	switch typ {
	case "", HealthCheckTCP, HealthCheckHTTP, HealthCheckUDP:
	default:
		errs.addf(hp+".type", nil, "invalid type %q: must be %q, %q or %q", typ, HealthCheckTCP, HealthCheckHTTP, HealthCheckUDP)
		return
	}
	if typ == HealthCheckUDP && !udp {
		errs.add(hp+".type", `"udp" checks are only for backends of udp listeners`, nil)
	}
	payload := func(field, text, hexText string, limit int) int {
		if text != "" && hexText != "" {
			errs.addf(hp+"."+field, nil, "set %s or %s_hex, not both", field, field)
			return 0
		}
		b, err := CheckPayload(text, hexText)
		if err != nil {
			errs.addf(hp+"."+field+"_hex", nil, "invalid hex: %v", err)
			return 0
		}
		if len(b) > limit {
			errs.addf(hp+"."+field, nil, "at most %d bytes", limit)
		}
		return len(b)
	}
	sendLen := payload("send", hc.Send, hc.SendHex, MaxCheckSend)
	expectLen := payload("expect", hc.Expect, hc.ExpectHex, MaxCheckExpect)
	switch typ {
	case HealthCheckHTTP:
		if sendLen+expectLen > 0 {
			errs.add(hp, `send and expect are for "tcp" and "udp" checks (an "http" check uses http)`, nil)
		}
		if h := hc.HTTP; h != nil {
			if h.Path != "" && (!httpPathRE.MatchString(h.Path) || len(h.Path) > 1024) {
				errs.addf(hp+".http.path", nil, "invalid path %q: must start with / and contain no spaces or control characters", h.Path)
			}
			if h.Host != "" {
				host := h.Host
				if hh, _, err := net.SplitHostPort(host); err == nil {
					host = strings.Trim(hh, "[]")
				}
				if _, err := netip.ParseAddr(host); err != nil && (!hostnameRE.MatchString(host) || len(host) > 253) {
					errs.addf(hp+".http.host", nil, "invalid host %q", h.Host)
				}
			}
			for k, c := range h.ExpectStatus {
				if c < 100 || c > 599 {
					errs.addf(joinIndex(hp+".http.expect_status", k), nil, "invalid status %d (must be 100-599)", c)
				}
			}
		}
	case HealthCheckUDP:
		if sendLen == 0 {
			errs.add(hp+".send", `required on "udp" checks (send or send_hex)`, nil)
		}
		if hc.TLS {
			errs.add(hp+".tls", `not valid on "udp" checks`, nil)
		}
	}
	if typ != HealthCheckHTTP && hc.HTTP != nil {
		errs.add(hp+".http", `only valid with type "http"`, nil)
	}
}

// validateRoutes checks a listener's SNI routes.
func validateRoutes(l Listener, lp string, backends map[string]int, referenced map[string]bool, errs *Errors) {
	seen := map[string]string{}
	for i, r := range l.Routes {
		rp := joinIndex(lp+".routes", i)
		if r.Backend == "" {
			errs.add(rp+".backend", "must name a backend", nil)
		} else if _, ok := backends[r.Backend]; !ok {
			errs.addf(rp+".backend", nil, "backend %q is not defined in proxy.backends", r.Backend)
		}
		referenced[r.Backend] = true
		if len(r.SNI) == 0 {
			errs.add(rp+".sni", "at least one server name is required", nil)
		}
		for k, n := range r.SNI {
			np := joinIndex(rp+".sni", k)
			if !sniPatternRE.MatchString(n) || len(n) > 253 {
				errs.addf(np, nil, "invalid server name %q: must be a DNS name, or *. followed by one", n)
				continue
			}
			key := strings.ToLower(n)
			if other, dup := seen[key]; dup {
				errs.addf(np, nil, "server name %q is also in %s", n, other)
			}
			seen[key] = np
		}
	}
}

// validatePerClient checks a listener's per_client limits.
func validatePerClient(pc *PerClientLimits, pp string, errs *Errors) {
	if pc == nil {
		return
	}
	if pc.MaxConnections < 0 {
		errs.add(pp+".max_connections", "must not be negative (0 or unset: no limit)", nil)
	}
	if pc.MaxRate < 0 {
		errs.add(pp+".max_rate", "must not be negative (0 or unset: no limit)", nil)
	}
	if pc.MaxConnections == 0 && pc.MaxRate == 0 {
		errs.add(pp, "set max_connections, max_rate or both", nil)
	}
	if d := pc.RatePeriod; d != nil {
		if d.Duration < time.Second || d.Duration > MaxRatePeriod {
			errs.addf(pp+".rate_period", nil, "must be 1s-%s", MaxRatePeriod)
		} else if pc.MaxRate == 0 {
			errs.add(pp+".rate_period", "only valid with max_rate", nil)
		}
	}
}
