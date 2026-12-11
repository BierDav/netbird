//go:build darwin || linux

package ike

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

// TestProbeViennaHTTPS requires the probe credentials and the IPv4 address of
// ipsec-prod-dtp-at-vienna-13796.gen-vpn.com as the first probe gateway.
func TestProbeViennaHTTPS(t *testing.T) {
	cfg, gateways := probeConfig(t)
	cfg.VerifyServer = func(cert *x509.Certificate) error {
		return cert.VerifyHostname("ipsec-prod-dtp-at-vienna-13796.gen-vpn.com")
	}
	curl, err := exec.LookPath("curl")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", "ipinfo.io")
	require.NoError(t, err)
	require.NotEmpty(t, addresses, "ipinfo.io needs an IPv4 address")

	session := probeConnect(t, cfg, gateways[0])
	defer func() { require.NoError(t, session.Close()) }()
	require.NoError(t, session.CheckLiveness(ctx), "Vienna gateway should acknowledge an authenticated IKE liveness request")
	device, stack, err := wgbackend.CreateNetTUN([]netip.Addr{session.Child().VirtualIP}, nil, 1280)
	require.NoError(t, err)

	// This TUN exists only in-process. The host routes never carry test traffic.
	send, err := session.BindPackets(func(packet []byte) {
		if _, err := device.Write([][]byte{packet}, 0); err != nil {
			t.Logf("inject ESP packet into test stack: %v", err)
		}
	})
	if err != nil {
		if closeErr := device.Close(); closeErr != nil {
			t.Logf("close test stack: %v", closeErr)
		}
		t.Fatal(err)
	}
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		buffers, sizes := [][]byte{make([]byte, 1500)}, make([]int, 1)
		for {
			if _, err := device.Read(buffers, sizes, 0); err != nil {
				return
			}
			if err := send(buffers[0][:sizes[0]]); err != nil {
				t.Logf("send test packet: %v", err)
				return
			}
		}
	}()
	defer func() {
		closeErr := session.Close()
		deviceErr := device.Close()
		<-pumpDone
		require.NoError(t, closeErr)
		require.NoError(t, deviceErr)
	}()

	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer listener.Close()
	target := netip.AddrPortFrom(addresses[0].Unmap(), 443)
	relayDone := make(chan error, 1)
	go func() {
		relayDone <- probeRelayHTTPS(ctx, listener, stack, target)
	}()
	// Keep TLS and hostname verification in curl. Redirect only its TCP socket.
	output, curlErr := exec.CommandContext(ctx, curl, "--disable", "-4fsS", "--noproxy", "*", "--max-time", "15",
		"--connect-to", "ipinfo.io:443:"+listener.Addr().String(), "https://ipinfo.io/json").Output()
	_ = listener.Close()
	relayErr := <-relayDone
	require.NoError(t, curlErr, "curl through Vienna, relay: %v", relayErr)
	require.NoError(t, relayErr)
	var location struct{ City, Country string }
	require.NoError(t, json.Unmarshal(output, &location))
	require.Equal(t, "Vienna", location.City, "ipinfo city")
	require.Equal(t, "AT", location.Country, "ipinfo country")
}

func probeRelayHTTPS(ctx context.Context, listener *net.TCPListener, stack *wgbackend.NetstackNet, target netip.AddrPort) error {
	local, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer local.Close()
	upstream, err := stack.DialContextTCPAddrPort(ctx, target)
	if err != nil {
		return err
	}
	defer upstream.Close()
	deadline, _ := ctx.Deadline()
	if err := local.SetDeadline(deadline); err != nil {
		return err
	}
	if err := upstream.SetDeadline(deadline); err != nil {
		return err
	}
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(upstream, local)
		_ = upstream.CloseWrite()
	}()
	_, err = io.Copy(local, upstream)
	_ = local.Close()
	<-sent
	return err
}
