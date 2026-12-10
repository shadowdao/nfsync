// Package proxyhandoff is the agent side of proxy mode (spec section 14,
// decision D18; docs/design/builtin-proxy.md section 3.2). It compiles the
// manifest's proxy stanza and the lists its listeners use into the
// handoff document (internal/proxy/handoff), writes it into the handoff
// directory, and waits for the built-in proxy (`nfsync proxy`, a separate
// unprivileged process) to acknowledge it in its status file.
//
// The agent never starts, stops or signals the proxy. The two processes
// share two directories, each written by one side only: the agent writes
// config.json and freshness.json into proxy.handoff_dir, the proxy writes
// status.json into proxy.status_dir.
package proxyhandoff

import (
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/proxy/handoff"
)

// Input is what Compile needs.
type Input struct {
	// Manifest is the verified manifest; its Proxy stanza is compiled.
	Manifest *config.Manifest
	// ManifestSHA256 is the hex sha256 of the manifest bytes.
	ManifestSHA256 string
	// Lists holds the agent's loaded lists by name, with their expiry
	// times (the proxy enforces expiry itself, so expired entries are
	// passed on, and config.json does not change when one expires).
	Lists map[string]lists.List
	// Local is the agent's local settings for the proxy (LocalFrom).
	Local handoff.Local
}

// LocalFrom returns the proxy-related local settings of an agent config,
// with defaults for unset values.
func LocalFrom(c *config.AgentConfig) handoff.Local {
	l := handoff.Local{
		AllowFailOpen:  c.AllowFailOpen,
		LogConnections: c.Proxy.LogConnections,
		LogRate:        config.DefaultProxyLogRate,
	}
	if l.LogConnections == "" {
		l.LogConnections = config.DefaultProxyLogConnections
	}
	if c.Proxy.MaxConnections != nil {
		l.MaxConnections = *c.Proxy.MaxConnections
	}
	if c.Proxy.LogRate != nil {
		l.LogRate = *c.Proxy.LogRate
	}
	methods := c.Revocation.Methods
	if methods == nil {
		methods = config.AllRevocationMethods
	}
	enabled := c.Revocation.Enabled == nil || *c.Revocation.Enabled
	l.Revocation = enabled && slices.Contains(methods, config.RevokeProxy)
	return l
}

// Compile builds the handoff config from in, with every default of the
// stanza filled in. It does not validate the result beyond what it needs
// to build it; Applier.Validate (handoff.Encode) does.
func Compile(in Input) (*handoff.Config, error) {
	m := in.Manifest
	if m == nil || m.Proxy == nil {
		return nil, fmt.Errorf("proxy: the manifest has no proxy stanza")
	}
	if m.Version > math.MaxInt64 {
		return nil, fmt.Errorf("version: %d is too large for the proxy handoff", m.Version)
	}
	p := m.Proxy
	out := &handoff.Config{
		Format:          handoff.Format,
		ManifestVersion: int64(m.Version),
		ManifestSHA256:  in.ManifestSHA256,
		Local:           in.Local,
	}

	dur := func(d *config.Duration, def time.Duration) handoff.Duration {
		if d != nil {
			return handoff.Duration(d.Duration)
		}
		return handoff.Duration(def)
	}
	t := p.Timeouts
	if t == nil {
		t = &config.ProxyTimeouts{}
	}
	out.Proxy.Timeouts = handoff.Timeouts{
		Connect:     dur(t.Connect, config.DefaultProxyConnectTimeout),
		Client:      dur(t.Client, config.DefaultProxyClientTimeout),
		Server:      dur(t.Server, config.DefaultProxyServerTimeout),
		ProxyHeader: dur(t.ProxyHeader, config.DefaultProxyHeaderTimeout),
	}
	// The newer timeouts stay 0 (omitted) at their defaults, so that a
	// config not using them is readable by proxies that predate them.
	opt := func(d *config.Duration, def time.Duration) handoff.Duration {
		if d == nil || d.Duration == def {
			return 0
		}
		return handoff.Duration(d.Duration)
	}
	out.Proxy.Timeouts.Queue = opt(t.Queue, config.DefaultQueueTimeout)
	out.Proxy.Timeouts.ClientHello = opt(t.ClientHello, config.DefaultClientHelloTimeout)
	out.Proxy.Timeouts.UDP = opt(t.UDP, config.DefaultUDPTimeout)
	out.Proxy.ResolveInterval = dur(p.ResolveInterval, config.DefaultResolveInterval)

	out.Proxy.Backends = make([]handoff.Backend, 0, len(p.Backends))
	for i, b := range p.Backends {
		hb := handoff.Backend{Name: b.Name, Balance: b.Balance, SendProxyV2: b.SendProxyV2,
			HealthCheck: handoff.HealthCheck{Enabled: true, Interval: handoff.Duration(config.DefaultHealthCheckInterval),
				Fall: config.DefaultHealthCheckFall, Rise: config.DefaultHealthCheckRise}}
		if hb.Balance == "" {
			hb.Balance = config.BalanceRoundRobin
		}
		if hc := b.HealthCheck; hc != nil {
			if hc.Enabled != nil {
				hb.HealthCheck.Enabled = *hc.Enabled
			}
			if hc.Interval != nil {
				hb.HealthCheck.Interval = handoff.Duration(hc.Interval.Duration)
			}
			if hc.Fall > 0 {
				hb.HealthCheck.Fall = hc.Fall
			}
			if hc.Rise > 0 {
				hb.HealthCheck.Rise = hc.Rise
			}
			if err := compileCheck(hc, &hb.HealthCheck); err != nil {
				return nil, fmt.Errorf("proxy.backends[%d].health_check: %w", i, err)
			}
		}
		if b.SlowStart != nil {
			hb.SlowStart = handoff.Duration(b.SlowStart.Duration)
		}
		for k, s := range b.Servers {
			addr, err := serverAddress(s.Address)
			if err != nil {
				return nil, fmt.Errorf("proxy.backends[%d].servers[%d].address: %w", i, k, err)
			}
			hs := handoff.Server{Name: s.Name, Address: addr, Backup: s.Backup, MaxConnections: s.MaxConnections}
			if s.Weight != nil && *s.Weight != 1 {
				w := *s.Weight
				hs.Weight = &w
			}
			hb.Servers = append(hb.Servers, hs)
		}
		out.Proxy.Backends = append(out.Proxy.Backends, hb)
	}

	out.Proxy.Listeners = make([]handoff.Listener, 0, len(p.Listeners))
	for i, l := range p.Listeners {
		lp := fmt.Sprintf("proxy.listeners[%d]", i)
		hl := handoff.Listener{Name: l.Name, Address: "0.0.0.0", Port: l.Port, Backend: l.Backend,
			AcceptProxy: l.AcceptProxy, Allow: slices.Clone(l.Allow), Deny: slices.Clone(l.Deny),
			MaxConnections: l.MaxConnections, OnFailure: l.OnFailure,
			DropEstablished: true, MaxKills: config.DefaultMaxKills}
		if l.Mode == config.ProxyModeUDP {
			hl.Mode = handoff.ModeUDP
		}
		for _, r := range l.Routes {
			hr := handoff.Route{Backend: r.Backend}
			for _, n := range r.SNI {
				hr.SNI = append(hr.SNI, strings.ToLower(n))
			}
			hl.Routes = append(hl.Routes, hr)
		}
		if pc := l.PerClient; pc != nil {
			hl.PerClient = &handoff.PerClient{MaxConnections: pc.MaxConnections, MaxRate: pc.MaxRate}
			if pc.MaxRate > 0 {
				hl.PerClient.RatePeriod = handoff.Duration(config.DefaultRatePeriod)
				if pc.RatePeriod != nil {
					hl.PerClient.RatePeriod = handoff.Duration(pc.RatePeriod.Duration)
				}
			}
		}
		if l.Address != "" {
			a, err := netip.ParseAddr(l.Address)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("%s.address: invalid IP address %q", lp, l.Address)
			}
			hl.Address = a.Unmap().String()
		}
		if hl.OnFailure == "" {
			hl.OnFailure = config.FailClosed
		}
		if l.MaxStaleness != nil {
			hl.MaxStaleness = handoff.Duration(l.MaxStaleness.Duration)
		}
		if rv := l.Revocation; rv != nil {
			if rv.DropEstablished != nil {
				hl.DropEstablished = *rv.DropEstablished
			}
			if rv.MaxKills > 0 {
				hl.MaxKills = rv.MaxKills
			}
		}
		for _, ref := range []struct {
			field string
			names []string
		}{{"deny", l.Deny}, {"allow", l.Allow}} {
			for j, n := range ref.names {
				ls, ok := in.Lists[n]
				if !ok {
					return nil, fmt.Errorf("%s.%s[%d]: list %q is not loaded", lp, ref.field, j, n)
				}
				if out.Lists == nil {
					out.Lists = map[string]handoff.List{}
				}
				out.Lists[n] = handoff.ListFrom(ls)
			}
		}
		out.Proxy.Listeners = append(out.Proxy.Listeners, hl)
	}
	return out, nil
}

// serverAddress normalises a server address: an IP host in canonical form
// (IPv4-mapped IPv6 unmapped), a DNS name as written (the proxy resolves
// it).
func serverAddress(s string) (string, error) {
	host, port, err := config.ParseServerAddress(s)
	if err != nil {
		return "", err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// compileCheck copies a health check's type, port, payloads (as hex), HTTP
// settings and TLS into out.
func compileCheck(hc *config.HealthCheck, out *handoff.HealthCheck) error {
	if hc.Type != config.HealthCheckTCP {
		out.Type = hc.Type
	}
	out.Port, out.TLS = hc.Port, hc.TLS
	send, err := config.CheckPayload(hc.Send, hc.SendHex)
	if err != nil {
		return fmt.Errorf("send_hex: %w", err)
	}
	expect, err := config.CheckPayload(hc.Expect, hc.ExpectHex)
	if err != nil {
		return fmt.Errorf("expect_hex: %w", err)
	}
	out.Send, out.Expect = hex.EncodeToString(send), hex.EncodeToString(expect)
	if hc.Type == config.HealthCheckHTTP {
		h := handoff.HTTPCheck{Path: "/"}
		if hc.HTTP != nil {
			if hc.HTTP.Path != "" {
				h.Path = hc.HTTP.Path
			}
			h.Host = hc.HTTP.Host
			h.ExpectStatus = slices.Clone(hc.HTTP.ExpectStatus)
		}
		out.HTTP = &h
	}
	return nil
}
