package ike

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The probe tests talk to a real Norton gateway and run only when
// NB_NORTON_PROBE_CERT, NB_NORTON_PROBE_KEY (PEM files) and
// NB_NORTON_PROBE_GATEWAYS (comma-separated IPs) are set.
func probeConfig(t *testing.T) (Config, []netip.Addr) {
	t.Helper()
	certFile, keyFile := os.Getenv("NB_NORTON_PROBE_CERT"), os.Getenv("NB_NORTON_PROBE_KEY")
	gws := os.Getenv("NB_NORTON_PROBE_GATEWAYS")
	if certFile == "" || keyFile == "" || gws == "" {
		t.Skip("NB_NORTON_PROBE_* not set")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	require.NoError(t, err)
	roots, err := x509.SystemCertPool()
	require.NoError(t, err)
	var addrs []netip.Addr
	for _, s := range strings.Split(gws, ",") {
		addrs = append(addrs, netip.MustParseAddr(strings.TrimSpace(s)))
	}
	return Config{
		Certificate: pair.Certificate[0],
		Signer:      pair.PrivateKey.(crypto.Signer),
		LocalID:     leaf.Subject.CommonName,
		RemoteID:    "ipsec.gen-vpn.com",
		Roots:       roots,
		VerifyServer: func(c *x509.Certificate) error {
			t.Logf("gateway certificate: subject %q, SANs %v, issuer %q", c.Subject.String(), c.DNSNames, c.Issuer.CommonName)
			return nil
		},
	}, addrs
}

func probeConnect(t *testing.T, cfg Config, gw netip.Addr) *Session {
	t.Helper()
	ap := netip.AddrPortFrom(gw, NATTPort)
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(ap))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	s, err := Connect(ctx, conn, ap, cfg)
	require.NoError(t, err, "connect to %s", gw)
	t.Logf("%s: up in %v, virtual IP %s, DNS %v", gw, time.Since(start).Round(time.Millisecond), s.Child().VirtualIP, s.Child().DNS)
	return s
}

// dnsThrough sends one DNS query for example.com through the tunnel and
// returns the number of answers.
func dnsThrough(t *testing.T, s *Session, server netip.Addr) (int, error) {
	t.Helper()
	esp, err := NewESP(s.Child())
	require.NoError(t, err)
	replies := make(chan []byte, 4)
	s.espMu.Lock()
	s.esp = func(d []byte) {
		p, err := esp.Open(nil, d)
		if err == nil && p != nil {
			replies <- p
		}
	}
	s.espMu.Unlock()

	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	pkt := udpPacket(s.Child().VirtualIP, server, 40000, 53, query)
	for i := 0; i < 3; i++ {
		d, err := esp.Seal(nil, pkt)
		require.NoError(t, err)
		_, err = s.conn.Write(d)
		require.NoError(t, err)
		select {
		case r := <-replies:
			ihl := int(r[0]&0x0f) * 4
			dns := r[ihl+8:]
			return int(binary.BigEndian.Uint16(dns[6:])), nil
		case <-time.After(2 * time.Second):
		}
	}
	return 0, errTimeout
}

func udpPacket(src, dst netip.Addr, sport, dport uint16, data []byte) []byte {
	p := make([]byte, 28+len(data))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:], s4[:])
	copy(p[16:], d4[:])
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(data)))
	copy(p[28:], data)
	return p // UDP checksum 0: optional for IPv4
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func TestProbeSingle(t *testing.T) {
	cfg, gws := probeConfig(t)
	s := probeConnect(t, cfg, gws[0])
	defer func() { assert.NoError(t, s.Close()) }()
	n, err := dnsThrough(t, s, netip.MustParseAddr("1.1.1.1"))
	require.NoError(t, err, "DNS through the tunnel")
	assert.Greater(t, n, 0, "example.com should resolve through the tunnel")
}

// TestProbeConcurrent holds one session per gateway, plus a second one to the
// first gateway, and checks that every one still carries traffic.
func TestProbeConcurrent(t *testing.T) {
	cfg, gws := probeConfig(t)
	targets := append(append([]netip.Addr{}, gws...), gws[0])
	sessions := make([]*Session, len(targets))
	for i, gw := range targets {
		sessions[i] = probeConnect(t, cfg, gw)
	}
	defer func() {
		for _, s := range sessions {
			_ = s.Close()
		}
	}()
	var wg sync.WaitGroup
	for i, s := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := dnsThrough(t, s, netip.MustParseAddr("1.1.1.1"))
			assert.NoError(t, err, "session %d to %s", i, targets[i])
			t.Logf("session %d to %s: %d answers, err %v", i, targets[i], n, err)
		}()
	}
	wg.Wait()
}
