// Package ike is a minimal IKEv2 initiator (RFC 7296) for Norton VPN gateways.
// It speaks exactly one suite: X25519, AES-GCM-256 with a 16-byte ICV,
// PRF HMAC-SHA2-256, certificate authentication, UDP encapsulation on port 4500
// (RFC 3948) and IKE fragmentation (RFC 7383).
package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
)

type exchangeType uint8

const (
	exchangeSAInit        exchangeType = 34
	exchangeAuth          exchangeType = 35
	exchangeCreateChild   exchangeType = 36
	exchangeInformational exchangeType = 37
)

type payloadType uint8

const (
	payloadNone    payloadType = 0
	payloadSA      payloadType = 33
	payloadKE      payloadType = 34
	payloadIDi     payloadType = 35
	payloadIDr     payloadType = 36
	payloadCert    payloadType = 37
	payloadCertReq payloadType = 38
	payloadAuth    payloadType = 39
	payloadNonce   payloadType = 40
	payloadNotify  payloadType = 41
	payloadDelete  payloadType = 42
	payloadTSi     payloadType = 44
	payloadTSr     payloadType = 45
	payloadSK      payloadType = 46
	payloadCP      payloadType = 47
	payloadSKF     payloadType = 53
)

type notifyType uint16

const (
	notifyUnsupportedCritical notifyType = 1
	notifyInvalidSyntax       notifyType = 7
	notifyNoProposalChosen    notifyType = 14
	notifyInvalidKE           notifyType = 17
	notifyAuthFailed          notifyType = 24
	notifyTSUnacceptable      notifyType = 38
	notifyTemporaryFailure    notifyType = 43
	notifyInitialContact      notifyType = 16384
	notifyCookie              notifyType = 16390
	notifyNATSourceIP         notifyType = 16388
	notifyNATDestinationIP    notifyType = 16389
	notifyFragmentation       notifyType = 16430
	notifySignatureHashAlgs   notifyType = 16431
	// errorNotifyLimit separates error notifications from status ones (RFC 7296 3.10.1).
	errorNotifyLimit notifyType = 16384
)

const (
	flagInitiator = 0x08
	flagResponse  = 0x20

	ikeVersion       = 0x20
	headerLen        = 28
	genericHeaderLen = 4
)

var errShort = errors.New("message truncated")

type header struct {
	spiI, spiR uint64
	next       payloadType
	exchange   exchangeType
	flags      uint8
	msgID      uint32
	length     uint32
}

func (h header) marshal() []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint64(b[0:], h.spiI)
	binary.BigEndian.PutUint64(b[8:], h.spiR)
	b[16] = byte(h.next)
	b[17] = ikeVersion
	b[18] = byte(h.exchange)
	b[19] = h.flags
	binary.BigEndian.PutUint32(b[20:], h.msgID)
	binary.BigEndian.PutUint32(b[24:], h.length)
	return b
}

func parseHeader(b []byte) (header, error) {
	if len(b) < headerLen {
		return header{}, errShort
	}
	h := header{
		spiI:     binary.BigEndian.Uint64(b[0:]),
		spiR:     binary.BigEndian.Uint64(b[8:]),
		next:     payloadType(b[16]),
		exchange: exchangeType(b[18]),
		flags:    b[19],
		msgID:    binary.BigEndian.Uint32(b[20:]),
		length:   binary.BigEndian.Uint32(b[24:]),
	}
	if b[17]>>4 != 2 {
		return header{}, fmt.Errorf("IKE major version %d", b[17]>>4)
	}
	if int(h.length) != len(b) {
		return header{}, fmt.Errorf("length field %d, datagram %d", h.length, len(b))
	}
	return h, nil
}

func (h header) isResponse() bool { return h.flags&flagResponse != 0 }

type payload struct {
	typ  payloadType
	body []byte
}

// encodePayloads chains payloads and returns the first payload's type.
func encodePayloads(ps []payload) (payloadType, []byte) {
	if len(ps) == 0 {
		return payloadNone, nil
	}
	var out []byte
	for i, p := range ps {
		next := payloadNone
		if i+1 < len(ps) {
			next = ps[i+1].typ
		}
		hdr := make([]byte, genericHeaderLen)
		hdr[0] = byte(next)
		binary.BigEndian.PutUint16(hdr[2:], uint16(genericHeaderLen+len(p.body)))
		out = append(out, hdr...)
		out = append(out, p.body...)
	}
	return ps[0].typ, out
}

// decodePayloads walks a payload chain. An encrypted payload (SK or SKF) ends
// the chain: its body runs to the end of the message.
func decodePayloads(first payloadType, b []byte) ([]payload, error) {
	var out []payload
	typ := first
	for typ != payloadNone {
		if len(b) < genericHeaderLen {
			return nil, errShort
		}
		next := payloadType(b[0])
		critical := b[1]&0x80 != 0
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < genericHeaderLen || n > len(b) {
			return nil, fmt.Errorf("payload %d length %d", typ, n)
		}
		if !knownPayload(typ) && critical {
			return nil, fmt.Errorf("unsupported critical payload %d", typ)
		}
		out = append(out, payload{typ: typ, body: b[genericHeaderLen:n]})
		if typ == payloadSK || typ == payloadSKF {
			// The inner chain starts with `next`; keep it for the decryptor.
			out[len(out)-1].body = b[:n]
			return out, nil
		}
		b = b[n:]
		typ = next
	}
	return out, nil
}

func knownPayload(t payloadType) bool {
	switch t {
	case payloadSA, payloadKE, payloadIDi, payloadIDr, payloadCert, payloadCertReq, payloadAuth,
		payloadNonce, payloadNotify, payloadDelete, payloadTSi, payloadTSr, payloadSK, payloadCP, payloadSKF:
		return true
	}
	return false
}

func find(ps []payload, t payloadType) []byte {
	for _, p := range ps {
		if p.typ == t {
			return p.body
		}
	}
	return nil
}

// notify is a Notify payload body (RFC 7296 3.10).
type notify struct {
	protocol uint8
	spi      []byte
	typ      notifyType
	data     []byte
}

func (n notify) marshal() []byte {
	b := []byte{n.protocol, byte(len(n.spi)), 0, 0}
	binary.BigEndian.PutUint16(b[2:], uint16(n.typ))
	b = append(b, n.spi...)
	return append(b, n.data...)
}

func parseNotify(b []byte) (notify, error) {
	if len(b) < 4 || len(b) < 4+int(b[1]) {
		return notify{}, errShort
	}
	return notify{
		protocol: b[0],
		typ:      notifyType(binary.BigEndian.Uint16(b[2:])),
		spi:      b[4 : 4+int(b[1])],
		data:     b[4+int(b[1]):],
	}, nil
}

func notifies(ps []payload) []notify {
	var out []notify
	for _, p := range ps {
		if p.typ != payloadNotify {
			continue
		}
		if n, err := parseNotify(p.body); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func findNotify(ps []payload, t notifyType) (notify, bool) {
	for _, n := range notifies(ps) {
		if n.typ == t {
			return n, true
		}
	}
	return notify{}, false
}

// errorNotify returns the first error notification in ps as an error.
func errorNotify(ps []payload) error {
	for _, n := range notifies(ps) {
		if n.typ < errorNotifyLimit {
			return fmt.Errorf("peer reported %s", n.typ)
		}
	}
	return nil
}

func (t notifyType) String() string {
	switch t {
	case notifyUnsupportedCritical:
		return "UNSUPPORTED_CRITICAL_PAYLOAD"
	case notifyInvalidSyntax:
		return "INVALID_SYNTAX"
	case notifyNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN"
	case notifyInvalidKE:
		return "INVALID_KE_PAYLOAD"
	case notifyAuthFailed:
		return "AUTHENTICATION_FAILED"
	case notifyTSUnacceptable:
		return "TS_UNACCEPTABLE"
	case notifyTemporaryFailure:
		return "TEMPORARY_FAILURE"
	}
	return fmt.Sprintf("notify %d", uint16(t))
}
