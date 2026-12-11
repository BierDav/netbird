package ike

import (
	"errors"
	"fmt"
)

// BindPackets attaches the IPv4 data path to an established session. The receive
// callback runs on the session's socket reader and must return promptly without
// calling Close. The returned function sends a packet through the session.
func (s *Session) BindPackets(receive func([]byte)) (func([]byte) error, error) {
	if receive == nil {
		return nil, errors.New("missing packet receiver")
	}
	esp, err := NewESP(s.child)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("IKE session is closed")
	}
	s.espMu.Lock()
	defer s.espMu.Unlock()
	if s.esp != nil {
		return nil, errors.New("IKE session already has a packet receiver")
	}
	s.esp = func(datagram []byte) {
		packet, err := esp.Open(nil, datagram)
		if err == nil && len(packet) != 0 {
			receive(packet)
		}
	}

	return func(packet []byte) error {
		select {
		case <-s.childRetired:
			return errPeerDeletedChild
		default:
		}
		datagram, err := esp.Seal(nil, packet)
		if err != nil {
			return fmt.Errorf("seal packet: %w", err)
		}
		if _, err := s.conn.Write(datagram); err != nil {
			return fmt.Errorf("send ESP datagram: %w", err)
		}
		return nil
	}, nil
}
