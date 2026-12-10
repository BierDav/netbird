//go:build (darwin && !ios) || (linux && !android)

package norton

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/netbirdio/netbird/client/internal/norton/ike"
	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/client/netevents"
)

const (
	viennaGatewayName = "ipsec-prod-dtp-at-vienna-13796.gen-vpn.com"
	ikeRemoteID       = "ipsec.gen-vpn.com"
)

// Gateway connects to a Norton endpoint using a provisioned device identity.
type Gateway struct {
	endpoints []netip.AddrPort
	config    ike.Config
	netEvents *netevents.Manager
}

// Vienna resolves the authenticated Vienna gateway before the exit route is installed.
func Vienna(ctx context.Context, device tls.Certificate, events *netevents.Manager) (*Gateway, error) {
	if len(device.Certificate) == 0 {
		return nil, errors.New("missing Norton device certificate")
	}
	signer, ok := device.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("missing Norton device signer")
	}
	leaf, err := x509.ParseCertificate(device.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse Norton device certificate: %w", err)
	}
	if leaf.Subject.CommonName == "" {
		return nil, errors.New("missing Norton device identity")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system certificate roots: %w", err)
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", viennaGatewayName)
	if err != nil {
		return nil, fmt.Errorf("resolve Vienna gateway: %w", err)
	}
	endpoints := make([]netip.AddrPort, 0, len(addresses))
	for _, address := range addresses {
		endpoints = append(endpoints, netip.AddrPortFrom(address.Unmap(), ike.NATTPort))
	}
	if len(endpoints) == 0 {
		return nil, errors.New("Vienna gateway has no IPv4 address")
	}
	return &Gateway{
		endpoints: endpoints,
		netEvents: events,
		config: ike.Config{
			Certificate: device.Certificate[0],
			Signer:      signer,
			LocalID:     leaf.Subject.CommonName,
			RemoteID:    ikeRemoteID,
			Roots:       roots,
			VerifyServer: func(cert *x509.Certificate) error {
				return cert.VerifyHostname(viennaGatewayName)
			},
		},
	}, nil
}

// Connect starts an authenticated session via NetBird's underlay dialer.
func (g *Gateway) Connect(ctx context.Context) (*ike.Session, error) {
	var result error
	for _, endpoint := range g.endpoints {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(result, err)
		}
		session, err := g.connectEndpoint(ctx, endpoint)
		if err == nil {
			return session, nil
		}
		result = errors.Join(result, err)
	}
	return nil, result
}

func (g *Gateway) connectEndpoint(ctx context.Context, endpoint netip.AddrPort) (*ike.Session, error) {
	dial := g.netEvents.StartDial(ctx)
	defer dial.Release()
	conn, err := nbnet.NewDialer().DialContext(dial.Ctx(), "udp4", endpoint.String())
	if err != nil {
		return nil, fmt.Errorf("dial Norton gateway: %w", err)
	}
	// Sweeping this socket leaves the TUN and its routes in place. The next
	// outbound packet can establish a new session over the current underlay.
	conn, err = dial.WrapConn(conn)
	if err != nil {
		return nil, fmt.Errorf("register Norton connection: %w", err)
	}
	session, err := ike.Connect(dial.Ctx(), conn, endpoint, g.config)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("establish Norton session: %w", err)
	}
	return session, nil
}
