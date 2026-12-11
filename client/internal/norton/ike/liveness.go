package ike

import (
	"context"
	"fmt"
	"net"
)

// CheckLiveness confirms that the gateway still holds the IKE SA via an
// authenticated empty INFORMATIONAL exchange (RFC 7296 section 2.4).
// A failed check invalidates the session, which the caller must close.
func (s *Session) CheckLiveness(ctx context.Context) error {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.mu.Lock()
	if s.closed || s.requestFailed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	id := s.nextMsgID
	s.nextMsgID++
	s.mu.Unlock()

	h := header{spiI: s.spiI, spiR: s.spiR, exchange: exchangeInformational, flags: flagInitiator, msgID: id}
	requests := sealMessage(s.keys, h, nil, false)
	exchange := handshake{tr: s, spiI: s.spiI}
	_, err := exchange.exchange(ctx, requests, id, func(message []byte) ([]payload, error) {
		reply, err := parseHeader(message)
		if err != nil || reply.spiR != s.spiR || reply.exchange != exchangeInformational || reply.flags&flagInitiator != 0 || reply.next != payloadSK {
			return nil, errIgnoreResponse
		}
		_, inner, fragment, err := openMessage(s.keys, message)
		if err != nil || fragment != nil || len(inner) != 0 {
			return nil, errIgnoreResponse
		}
		return []payload{}, nil
	})
	if err != nil {
		s.requestFailed = true
		return fmt.Errorf("check IKE liveness: %w", err)
	}
	return nil
}
