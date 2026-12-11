package ike

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RFC 7296 2.23 NAT detection and auth method 1 mandate SHA-1
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Config holds what an initiator needs for one gateway.
type Config struct {
	// Certificate is the client certificate (DER) and Signer its private key.
	Certificate []byte
	Signer      crypto.Signer
	// LocalID and RemoteID are FQDN identities, without a leading '@'.
	LocalID  string
	RemoteID string
	// Roots verifies the gateway's certificate chain.
	Roots *x509.CertPool
	// VerifyServer, if set, gets the verified leaf and may reject it.
	VerifyServer func(leaf *x509.Certificate) error
	// InitialContact asks the gateway to drop other SAs of this identity.
	InitialContact bool
}

// Child is an established ESP SA in tunnel mode with its configuration.
type Child struct {
	OutSPI, InSPI uint32
	OutKey, InKey []byte
	VirtualIP     netip.Addr
	DNS           []netip.Addr
}

// transport carries IKE messages; Session implements it over UDP 4500.
type transport interface {
	writeIKE(b []byte) error
	readIKE(ctx context.Context) ([]byte, error)
}

type handshake struct {
	cfg  Config
	tr   transport
	gw   netip.AddrPort
	spiI uint64
	spiR uint64
	ni   []byte
	nr   []byte
	priv *ecdh.PrivateKey

	msg1, msg2  []byte
	keys        *ikeKeys
	fragment    bool
	sigSHA256   bool
	childInSPI  uint32
	reassembly  reassembly
	serverChain []*x509.Certificate
}

var retransmits = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// errTimeout means the gateway never answered.
var errTimeout = errors.New("gateway did not answer")

// errIgnoreResponse means the datagram did not satisfy the exchange.
var errIgnoreResponse = errors.New("ignore IKE response")

func randomUint64() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if v := binary.BigEndian.Uint64(b[:]); v != 0 {
			return v
		}
	}
}

func randomSPI() uint32 {
	for {
		if v := uint32(randomUint64()); v >= 256 { // SPIs 1-255 are reserved (RFC 4303 2.1)
			return v
		}
	}
}

func natHash(spiI, spiR uint64, ap netip.AddrPort) []byte {
	h := sha1.New() //nolint:gosec
	h.Write(spiBytes(spiI, spiR))
	ip := ap.Addr().AsSlice()
	h.Write(ip)
	h.Write([]byte{byte(ap.Port() >> 8), byte(ap.Port())})
	return h.Sum(nil)
}

// exchange sends request datagrams until a matching response arrives.
func (hs *handshake) exchange(ctx context.Context, reqs [][]byte, msgID uint32, accept func([]byte) ([]payload, error)) ([]payload, error) {
	for _, wait := range retransmits {
		for _, r := range reqs {
			if err := hs.tr.writeIKE(r); err != nil {
				return nil, err
			}
		}
		deadline := time.Now().Add(wait)
		for {
			rctx, cancel := context.WithDeadline(ctx, deadline)
			m, err := hs.tr.readIKE(rctx)
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				break // retransmit
			}
			h, err := parseHeader(m)
			if err != nil || !h.isResponse() || h.spiI != hs.spiI || h.msgID != msgID {
				continue
			}
			ps, err := accept(m)
			if errors.Is(err, errIgnoreResponse) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if ps != nil {
				return ps, nil
			}
		}
	}
	return nil, errTimeout
}

func (hs *handshake) saInit(ctx context.Context) error {
	var cookie []byte
	for attempt := 0; attempt < 2; attempt++ {
		var ps []payload
		if cookie != nil {
			ps = append(ps, payload{payloadNotify, notify{typ: notifyCookie, data: cookie}.marshal()})
		}
		sigAlgs := binary.BigEndian.AppendUint16(nil, hashSHA256)
		ps = append(ps,
			payload{payloadSA, ikeProposal()},
			payload{payloadKE, marshalKE(hs.priv.PublicKey().Bytes())},
			payload{payloadNonce, hs.ni},
			// A source hash that cannot match makes the gateway assume NAT and
			// encapsulate ESP in UDP, which the userspace data path relies on.
			payload{payloadNotify, notify{typ: notifyNATSourceIP, data: natHash(hs.spiI, 0, netip.AddrPort{})}.marshal()},
			payload{payloadNotify, notify{typ: notifyNATDestinationIP, data: natHash(hs.spiI, 0, hs.gw)}.marshal()},
			payload{payloadNotify, notify{typ: notifyFragmentation}.marshal()},
			payload{payloadNotify, notify{typ: notifySignatureHashAlgs, data: sigAlgs}.marshal()},
		)
		first, body := encodePayloads(ps)
		h := header{spiI: hs.spiI, next: first, exchange: exchangeSAInit, flags: flagInitiator}
		h.length = uint32(headerLen + len(body))
		hs.msg1 = append(h.marshal(), body...)

		var resp []byte
		rps, err := hs.exchange(ctx, [][]byte{hs.msg1}, 0, func(m []byte) ([]payload, error) {
			h, err := parseHeader(m)
			if err != nil {
				return nil, errIgnoreResponse
			}
			ps, err := decodePayloads(h.next, m[headerLen:])
			if err != nil {
				return nil, fmt.Errorf("IKE_SA_INIT response: %w", err)
			}
			resp = m
			return ps, nil
		})
		if err != nil {
			return fmt.Errorf("IKE_SA_INIT: %w", err)
		}
		if n, ok := findNotify(rps, notifyCookie); ok && cookie == nil {
			cookie = n.data
			continue
		}
		if err := errorNotify(rps); err != nil {
			return fmt.Errorf("IKE_SA_INIT: %w", err)
		}
		hs.msg2 = resp
		return hs.processInitResponse(rps)
	}
	return errors.New("IKE_SA_INIT: gateway asked for a cookie twice")
}

func (hs *handshake) processInitResponse(ps []payload) error {
	h, _ := parseHeader(hs.msg2)
	if h.spiR == 0 {
		return errors.New("IKE_SA_INIT: responder SPI is zero")
	}
	hs.spiR = h.spiR
	if _, err := acceptedProposal(find(ps, payloadSA), protoIKE); err != nil {
		return fmt.Errorf("IKE_SA_INIT: %w", err)
	}
	peerPub, err := parseKE(find(ps, payloadKE))
	if err != nil {
		return fmt.Errorf("IKE_SA_INIT: %w", err)
	}
	hs.nr = find(ps, payloadNonce)
	if len(hs.nr) < 16 || len(hs.nr) > 256 {
		return fmt.Errorf("IKE_SA_INIT: nonce of %d bytes", len(hs.nr))
	}
	_, hs.fragment = findNotify(ps, notifyFragmentation)
	if n, ok := findNotify(ps, notifySignatureHashAlgs); ok {
		for d := n.data; len(d) >= 2; d = d[2:] {
			hs.sigSHA256 = hs.sigSHA256 || binary.BigEndian.Uint16(d) == hashSHA256
		}
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return fmt.Errorf("IKE_SA_INIT: peer key: %w", err)
	}
	shared, err := hs.priv.ECDH(pub)
	if err != nil {
		return fmt.Errorf("IKE_SA_INIT: X25519: %w", err)
	}
	skeyseed := prf(append(append([]byte{}, hs.ni...), hs.nr...), shared)
	hs.keys, err = deriveIKEKeys(skeyseed, hs.ni, hs.nr, hs.spiI, hs.spiR)
	return err
}

func (hs *handshake) authPayloads() ([]payload, error) {
	idi := marshalID(hs.cfg.LocalID)
	octets := append(append(append([]byte{}, hs.msg1...), hs.nr...), prf(hs.keys.pi, idi)...)
	auth, err := sign(hs.cfg.Signer, octets, hs.sigSHA256)
	if err != nil {
		return nil, err
	}
	ps := []payload{
		{payloadIDi, idi},
		{payloadCert, append([]byte{certX509Sig}, hs.cfg.Certificate...)},
	}
	if hs.cfg.InitialContact {
		ps = append(ps, payload{payloadNotify, notify{typ: notifyInitialContact}.marshal()})
	}
	ps = append(ps,
		payload{payloadCertReq, certReq(hs.cfg.Roots)},
		payload{payloadIDr, marshalID(hs.cfg.RemoteID)},
		payload{payloadAuth, auth},
		payload{payloadCP, cfgRequestPayload()},
		payload{payloadSA, espProposal(hs.childInSPI)},
		payload{payloadTSi, allIPv4()},
		payload{payloadTSr, allIPv4()},
	)
	return ps, nil
}

// certReq lists no CA hashes: the gateway then sends its certificate
// regardless, and the chain is checked against Roots locally.
func certReq(*x509.CertPool) []byte { return []byte{certX509Sig} }

func (hs *handshake) auth(ctx context.Context) (*Child, error) {
	ps, err := hs.authPayloads()
	if err != nil {
		return nil, err
	}
	h := header{spiI: hs.spiI, spiR: hs.spiR, exchange: exchangeAuth, flags: flagInitiator, msgID: 1}
	reqs := sealMessage(hs.keys, h, ps, hs.fragment)
	rps, err := hs.exchange(ctx, reqs, 1, func(m []byte) ([]payload, error) {
		rh, inner, frag, err := openMessage(hs.keys, m)
		if err != nil {
			return nil, errIgnoreResponse
		}
		if frag == nil {
			return inner, nil
		}
		ps, done, err := hs.reassembly.add(rh.msgID, frag)
		if err != nil || !done {
			return nil, err
		}
		return ps, nil
	})
	if err != nil {
		return nil, fmt.Errorf("IKE_AUTH: %w", err)
	}
	if err := errorNotify(rps); err != nil {
		return nil, fmt.Errorf("IKE_AUTH: %w", err)
	}
	if err := hs.verifyResponder(rps); err != nil {
		return nil, fmt.Errorf("IKE_AUTH: %w", err)
	}
	return hs.child(rps)
}

func (hs *handshake) verifyResponder(ps []payload) error {
	idr := find(ps, payloadIDr)
	if idr == nil {
		return errors.New("no IDr")
	}
	var certs []*x509.Certificate
	for _, p := range ps {
		if p.typ != payloadCert || len(p.body) < 2 || p.body[0] != certX509Sig {
			continue
		}
		c, err := x509.ParseCertificate(p.body[1:])
		if err != nil {
			return fmt.Errorf("gateway certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return errors.New("gateway sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         hs.cfg.Roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("gateway certificate: %w", err)
	}
	if hs.cfg.VerifyServer != nil {
		if err := hs.cfg.VerifyServer(certs[0]); err != nil {
			return err
		}
	}
	hs.serverChain = certs
	octets := append(append(append([]byte{}, hs.msg2...), hs.ni...), prf(hs.keys.pr, idr)...)
	return verify(certs[0].PublicKey, octets, find(ps, payloadAuth))
}

func (hs *handshake) child(ps []payload) (*Child, error) {
	spi, err := acceptedProposal(find(ps, payloadSA), protoESP)
	if err != nil {
		return nil, err
	}
	if len(spi) != 4 {
		return nil, fmt.Errorf("ESP SPI of %d bytes", len(spi))
	}
	vip, dns, err := parseCfgReply(find(ps, payloadCP))
	if err != nil {
		return nil, err
	}
	tsi, err := parseTS(find(ps, payloadTSi))
	if err != nil || !tsCovers(tsi, vip) {
		return nil, fmt.Errorf("TSi %v does not cover the virtual IP %s", tsi, vip)
	}
	const encLen = gcmKeyLen + gcmSaltLen
	km := prfPlus(hs.keys.d, append(append([]byte{}, hs.ni...), hs.nr...), 2*encLen)
	return &Child{
		OutSPI:    binary.BigEndian.Uint32(spi),
		InSPI:     hs.childInSPI,
		OutKey:    km[:encLen],
		InKey:     km[encLen:],
		VirtualIP: vip,
		DNS:       dns,
	}, nil
}

func tsCovers(ranges [][2]netip.Addr, a netip.Addr) bool {
	for _, r := range ranges {
		if r[0].Compare(a) <= 0 && a.Compare(r[1]) <= 0 {
			return true
		}
	}
	return false
}

// sign produces an AUTH payload body. RFC 7427 digital signatures are used
// when the gateway announced SHA2-256, else RSA PKCS#1 v1.5 with SHA-1.
func sign(s crypto.Signer, octets []byte, sha256Sig bool) ([]byte, error) {
	if _, ok := s.Public().(*rsa.PublicKey); !ok {
		return nil, fmt.Errorf("unsupported key type %T", s.Public())
	}
	if !sha256Sig {
		d := sha1.Sum(octets) //nolint:gosec
		sig, err := s.Sign(rand.Reader, d[:], crypto.SHA1)
		if err != nil {
			return nil, err
		}
		return append([]byte{authRSASig, 0, 0, 0}, sig...), nil
	}
	d := crypto.SHA256.New()
	d.Write(octets)
	sig, err := s.Sign(rand.Reader, d.Sum(nil), crypto.SHA256)
	if err != nil {
		return nil, err
	}
	b := []byte{authDigitalSig, 0, 0, 0, byte(len(algSHA256WithRSA))}
	b = append(b, algSHA256WithRSA...)
	return append(b, sig...), nil
}

// DER AlgorithmIdentifiers of RFC 7427 appendix A.
var (
	algSHA256WithRSA = []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00}
	algSHA384WithRSA = []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00}
	algSHA512WithRSA = []byte{0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00}
)

func verify(pub any, octets, auth []byte) error {
	rpub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("gateway key type %T", pub)
	}
	if len(auth) < 4 {
		return errors.New("short AUTH payload")
	}
	method, data := auth[0], auth[4:]
	switch method {
	case authRSASig:
		d := sha1.Sum(octets) //nolint:gosec
		return rsa.VerifyPKCS1v15(rpub, crypto.SHA1, d[:], data)
	case authDigitalSig:
		if len(data) < 1 || len(data) < 1+int(data[0]) {
			return errors.New("short signature AUTH")
		}
		alg, sig := data[1:1+int(data[0])], data[1+int(data[0]):]
		var h crypto.Hash
		switch {
		case bytes.Equal(alg, algSHA256WithRSA):
			h = crypto.SHA256
		case bytes.Equal(alg, algSHA384WithRSA):
			h = crypto.SHA384
		case bytes.Equal(alg, algSHA512WithRSA):
			h = crypto.SHA512
		default:
			return fmt.Errorf("gateway signature algorithm %x", alg)
		}
		d := h.New()
		d.Write(octets)
		return rsa.VerifyPKCS1v15(rpub, h, d.Sum(nil), sig)
	}
	return fmt.Errorf("gateway auth method %d", method)
}
