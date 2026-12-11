package ike

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var errPeerDeletedIKE = errors.New("gateway deleted the IKE SA")
var errPeerDeletedChild = errors.New("gateway deleted the ESP Child SA")

// peerRequests handles authenticated INFORMATIONAL requests from the original
// responder. Its sequence space is independent of our outgoing requests.
type peerRequests struct {
	keys         *ikeKeys
	spiI, spiR   uint64
	child        *Child
	nextID       uint32
	lastRequest  []byte
	lastResponse []byte
}

func (p *peerRequests) handle(s *Session, message []byte) error {
	h, err := parseHeader(message)
	if err != nil || h.spiI != p.spiI || h.spiR != p.spiR || h.flags&(flagInitiator|flagResponse) != 0 || h.exchange != exchangeInformational || h.next != payloadSK {
		return nil //nolint:nilerr // Unrelated datagrams must not interrupt the session.
	}
	// RFC 7296 sections 2.1 to 2.3 require retransmitting the cached response
	// for an identical request inside the one-message receive window.
	if bytes.Equal(p.lastRequest, message) {
		return s.writeIKE(p.lastResponse)
	}
	if h.msgID != p.nextID {
		return nil
	}
	_, payloads, fragment, err := openMessage(p.keys, message)
	if err != nil || fragment != nil {
		return nil //nolint:nilerr // Discard packets this handler cannot authenticate or decode.
	}
	responsePayloads, retired, validDelete := p.deleteResponse(payloads)
	if len(payloads) != 0 && !validDelete {
		return nil
	}
	// An empty encrypted INFORMATIONAL acknowledges a liveness probe
	// (RFC 7296 section 2.4). The I bit identifies the original initiator.
	h.flags = flagInitiator | flagResponse
	response := sealMessage(p.keys, h, responsePayloads, false)[0]
	if err := s.writeIKE(response); err != nil {
		return err
	}
	p.lastRequest = append(p.lastRequest[:0], message...)
	p.lastResponse = response
	p.nextID++
	return retired
}

func (p *peerRequests) deleteResponse(payloads []payload) ([]payload, error, bool) {
	var childDeleted, validDelete bool
	for _, item := range payloads {
		if item.typ != payloadDelete || len(item.body) < 4 {
			continue
		}
		body := item.body
		if bytes.Equal(body, []byte{protoIKE, 0, 0, 0}) {
			return nil, errPeerDeletedIKE, true
		}
		if body[0] != protoESP || body[1] != 4 || len(body) == 4 || len(body)-4 != 4*int(binary.BigEndian.Uint16(body[2:4])) {
			continue
		}
		validDelete = true
		if p.child == nil {
			continue
		}
		for spis := body[4:]; len(spis) > 0; spis = spis[4:] {
			childDeleted = childDeleted || binary.BigEndian.Uint32(spis[:4]) == p.child.OutSPI
		}
	}
	if !childDeleted {
		return nil, nil, validDelete
	}
	// The request names the gateway's inbound SPI. Acknowledge with ours
	// (RFC 7296 sections 1.4.1 and 3.11).
	body := binary.BigEndian.AppendUint32([]byte{protoESP, 4, 0, 1}, p.child.InSPI)
	p.child = nil
	return []payload{{payloadDelete, body}}, errPeerDeletedChild, true
}
