package backend

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// StateFormat is the version of the State document.
const StateFormat = 1

// stateDoc is the upgrade handoff document (section 5.3).
type stateDoc struct {
	Format  int           `json:"format"`
	Servers []savedServer `json:"servers"`
}

type savedServer struct {
	Backend     string `json:"backend"`
	Server      string `json:"server"`
	Address     string `json:"address"`
	SendProxyV2 bool   `json:"send_proxy_v2"`
	// Resolved is empty while never resolved.
	Resolved   string    `json:"resolved,omitempty"`
	Up         bool      `json:"up"`
	Passed     bool      `json:"passed"`
	Fails      int       `json:"fails"`
	Rises      int       `json:"rises"`
	LastChange time.Time `json:"last_change"`
	LastError  string    `json:"last_error,omitempty"`
	DNSError   string    `json:"dns_error,omitempty"`
	// Draining (SetDrain). Added in 0.3.0 within format 1: older processes ignore it.
	Draining bool `json:"draining,omitempty"`
}

// State returns the health, DNS and drain state of every current server as JSON, for the new process
// of a binary upgrade.
func (m *Manager) State() ([]byte, error) {
	doc := stateDoc{Format: StateFormat, Servers: []savedServer{}}
	for _, b := range m.table.Load().order {
		for _, s := range b.servers {
			s.mu.Lock()
			st := savedServer{
				Backend:     s.id.backend,
				Server:      s.id.server,
				Address:     s.id.address,
				SendProxyV2: s.id.sendProxy,
				Up:          s.up.Load(),
				Passed:      s.passed,
				Fails:       s.fails,
				Rises:       s.rises,
				LastChange:  s.lastChange,
				LastError:   s.lastErr,
				DNSError:    s.dnsErr,
				Draining:    s.draining.Load(),
			}
			if a := s.addr.Load(); a != nil {
				st.Resolved = a.String()
			}
			s.mu.Unlock()
			doc.Servers = append(doc.Servers, st)
		}
	}
	return json.Marshal(doc)
}

// Restore loads a State document from the previous process. Call it before the first Update:
// servers that Update creates with a matching identity start from the saved health, DNS and
// drain state instead of fresh (without slow start). A name-based server is still resolved by Update; if the address
// differs from the saved one, its health state restarts.
func (m *Manager) Restore(b []byte) error {
	var doc stateDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("backend state: %w", err)
	}
	if doc.Format != StateFormat {
		return fmt.Errorf("backend state: format %d is not supported (want %d)", doc.Format, StateFormat)
	}
	r := make(map[identity]savedServer, len(doc.Servers))
	for i, st := range doc.Servers {
		if st.Resolved != "" {
			if _, err := netip.ParseAddrPort(st.Resolved); err != nil {
				return fmt.Errorf("backend state: servers[%d].resolved: %v", i, err)
			}
		}
		if st.Fails < 0 || st.Rises < 0 {
			return fmt.Errorf("backend state: servers[%d]: negative counters", i)
		}
		r[identity{backend: st.Backend, server: st.Server, address: st.Address, sendProxy: st.SendProxyV2}] = st
	}
	m.mu.Lock()
	m.restored = r
	m.mu.Unlock()
	return nil
}

// restore applies saved state to a new server (not yet visible to other goroutines).
func (s *server) restore(st savedServer) {
	if s.host != "" && st.Resolved != "" {
		if ap, err := netip.ParseAddrPort(st.Resolved); err == nil && ap.Port() == s.port {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			s.addr.Store(&ap)
		}
	}
	s.up.Store(st.Up)
	s.passed, s.fails, s.rises = st.Passed, st.Fails, st.Rises
	if !st.LastChange.IsZero() {
		s.lastChange = st.LastChange
	}
	s.lastErr, s.dnsErr = st.LastError, st.DNSError
	s.draining.Store(st.Draining)
}
