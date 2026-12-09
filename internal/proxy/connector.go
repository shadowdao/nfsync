package proxy

import (
	"context"
	"net"
	"net/netip"

	"github.com/shadowdao/nfsync/internal/proxy/backend"
)

// ErrNoServer is returned by a Connector when no server is eligible.
var ErrNoServer = backend.ErrNoServer

// managerConnector adapts *backend.Manager to Connector.
type managerConnector struct{ *backend.Manager }

// NewConnector returns the production Connector over m.
func NewConnector(m *backend.Manager) Connector { return managerConnector{m} }

func (m managerConnector) Connect(ctx context.Context, be string, client netip.Addr, header []byte) (net.Conn, Upstream, func(), error) {
	c, s, release, err := m.Manager.Connect(ctx, be, client, header)
	return c, Upstream{Backend: s.Backend, Server: s.Name, Addr: s.Addr, ConnectTime: s.ConnectTime}, release, err
}
