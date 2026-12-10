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
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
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
		}
		for k, s := range b.Servers {
			addr, err := serverAddress(s.Address)
			if err != nil {
				return nil, fmt.Errorf("proxy.backends[%d].servers[%d].address: %w", i, k, err)
			}
			hb.Servers = append(hb.Servers, handoff.Server{Name: s.Name, Address: addr})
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
