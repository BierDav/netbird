package ike

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	protoIKE = 1
	protoESP = 3

	transformEncr = 1
	transformPRF  = 2
	transformDH   = 4
	transformESN  = 5

	encrAESGCM16   = 20
	prfHMACSHA256  = 5
	dhCurve25519   = 31
	esnNone        = 0
	attrKeyLength  = 14
	aesGCMKeyBits  = 256
	idFQDN         = 2
	certX509Sig    = 4
	authRSASig     = 1
	authDigitalSig = 14
	hashSHA256     = 2

	cfgRequest       = 1
	cfgReply         = 2
	attrInternalIP4  = 1
	attrInternalDNS4 = 3

	tsIPv4Range = 7
)

type transform struct {
	typ    uint8
	id     uint16
	keyLen uint16
}

func marshalProposal(protocol uint8, spi []byte, ts []transform) []byte {
	var body []byte
	for i, t := range ts {
		tb := []byte{3, 0, 0, 0, t.typ, 0, 0, 0}
		if i == len(ts)-1 {
			tb[0] = 0
		}
		binary.BigEndian.PutUint16(tb[6:], t.id)
		if t.keyLen != 0 {
			tb = append(tb, 0x80, attrKeyLength, byte(t.keyLen>>8), byte(t.keyLen))
		}
		binary.BigEndian.PutUint16(tb[2:], uint16(len(tb)))
		body = append(body, tb...)
	}
	p := []byte{0, 0, 0, 0, 1, protocol, byte(len(spi)), byte(len(ts))}
	p = append(p, spi...)
	p = append(p, body...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	return p
}

func ikeProposal() []byte {
	return marshalProposal(protoIKE, nil, []transform{
		{typ: transformEncr, id: encrAESGCM16, keyLen: aesGCMKeyBits},
		{typ: transformPRF, id: prfHMACSHA256},
		{typ: transformDH, id: dhCurve25519},
	})
}

func espProposal(spi uint32) []byte {
	return marshalProposal(protoESP, binary.BigEndian.AppendUint32(nil, spi), []transform{
		{typ: transformEncr, id: encrAESGCM16, keyLen: aesGCMKeyBits},
		{typ: transformESN, id: esnNone},
	})
}

// acceptedProposal parses the single proposal a responder returns and checks
// that it is the one suite offered.
func acceptedProposal(sa []byte, protocol uint8) (spi []byte, err error) {
	if len(sa) < 8 {
		return nil, errShort
	}
	plen := int(binary.BigEndian.Uint16(sa[2:]))
	if sa[0] != 0 || plen > len(sa) || plen < 8 {
		return nil, fmt.Errorf("malformed accepted SA")
	}
	if sa[5] != protocol {
		return nil, fmt.Errorf("accepted SA protocol %d, want %d", sa[5], protocol)
	}
	spiLen, n := int(sa[6]), int(sa[7])
	if 8+spiLen > plen {
		return nil, errShort
	}
	spi = sa[8 : 8+spiLen]
	rest := sa[8+spiLen : plen]
	for i := 0; i < n; i++ {
		if len(rest) < 8 {
			return nil, errShort
		}
		tlen := int(binary.BigEndian.Uint16(rest[2:]))
		if tlen < 8 || tlen > len(rest) {
			return nil, errShort
		}
		typ, id := rest[4], binary.BigEndian.Uint16(rest[6:])
		if err := checkTransform(typ, id, rest[8:tlen]); err != nil {
			return nil, err
		}
		rest = rest[tlen:]
	}
	return spi, nil
}

func checkTransform(typ uint8, id uint16, attrs []byte) error {
	ok := false
	switch typ {
	case transformEncr:
		ok = id == encrAESGCM16 && len(attrs) == 4 &&
			binary.BigEndian.Uint16(attrs) == 0x8000|attrKeyLength &&
			binary.BigEndian.Uint16(attrs[2:]) == aesGCMKeyBits
	case transformPRF:
		ok = id == prfHMACSHA256
	case transformDH:
		ok = id == dhCurve25519
	case transformESN:
		ok = id == esnNone
	}
	if !ok {
		return fmt.Errorf("responder chose transform %d/%d, which was not offered", typ, id)
	}
	return nil
}

func marshalKE(pub []byte) []byte {
	b := []byte{0, dhCurve25519, 0, 0}
	return append(b, pub...)
}

func parseKE(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errShort
	}
	if g := binary.BigEndian.Uint16(b); g != dhCurve25519 {
		return nil, fmt.Errorf("KE group %d", g)
	}
	return b[4:], nil
}

// marshalID returns an ID payload body; RFC 7296 2.15 signs this body.
func marshalID(fqdn string) []byte {
	return append([]byte{idFQDN, 0, 0, 0}, fqdn...)
}

// allIPv4 is a TS payload body for 0.0.0.0-255.255.255.255, any protocol and port.
func allIPv4() []byte {
	return []byte{1, 0, 0, 0,
		tsIPv4Range, 0, 0, 16, 0, 0, 0xff, 0xff,
		0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}
}

// parseTS returns the IPv4 ranges of a TS payload body.
func parseTS(b []byte) ([][2]netip.Addr, error) {
	if len(b) < 4 {
		return nil, errShort
	}
	n := int(b[0])
	b = b[4:]
	var out [][2]netip.Addr
	for i := 0; i < n; i++ {
		if len(b) < 4 {
			return nil, errShort
		}
		l := int(binary.BigEndian.Uint16(b[2:]))
		if l < 8 || l > len(b) {
			return nil, errShort
		}
		if b[0] == tsIPv4Range && l == 16 {
			start := netip.AddrFrom4([4]byte(b[8:12]))
			end := netip.AddrFrom4([4]byte(b[12:16]))
			out = append(out, [2]netip.Addr{start, end})
		}
		b = b[l:]
	}
	return out, nil
}

func cfgRequestPayload() []byte {
	return []byte{cfgRequest, 0, 0, 0,
		0, attrInternalIP4, 0, 0,
		0, attrInternalDNS4, 0, 0}
}

// parseCfgReply returns the virtual IPv4 address and DNS servers of a CP reply.
func parseCfgReply(b []byte) (netip.Addr, []netip.Addr, error) {
	if len(b) < 4 || b[0] != cfgReply {
		return netip.Addr{}, nil, fmt.Errorf("no CFG_REPLY")
	}
	var vip netip.Addr
	var dns []netip.Addr
	for b = b[4:]; len(b) >= 4; {
		typ := binary.BigEndian.Uint16(b) & 0x7fff
		l := int(binary.BigEndian.Uint16(b[2:]))
		if 4+l > len(b) {
			return netip.Addr{}, nil, errShort
		}
		v := b[4 : 4+l]
		switch {
		case typ == attrInternalIP4 && l == 4:
			vip = netip.AddrFrom4([4]byte(v))
		case typ == attrInternalDNS4 && l == 4:
			dns = append(dns, netip.AddrFrom4([4]byte(v)))
		}
		b = b[4+l:]
	}
	if !vip.IsValid() {
		return netip.Addr{}, nil, fmt.Errorf("CFG_REPLY without INTERNAL_IP4_ADDRESS")
	}
	return vip, dns, nil
}
