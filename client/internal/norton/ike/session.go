package ike

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// NATTPort is the UDP port of IKE and ESP after NAT traversal (RFC 3948).
const NATTPort = 4500

// Session is an IKE SA with one Child SA, carried over one UDP socket to the
// gateway's port 4500. IKE messages there start with four zero bytes
// (the non-ESP marker); everything else is ESP.
type Session struct {
	conn  net.Conn
	gw    netip.AddrPort
	child *Child
	keys  *ikeKeys
	spiI  uint64
	spiR  uint64

	ikeIn chan []byte
	// Published after IKE_AUTH. Only the socket reader mutates this state.
	peerRequests atomic.Pointer[peerRequests]
	// esp receives inbound ESP datagrams once the Child SA is up.
	espMu sync.RWMutex
	esp   func([]byte)

	mu            sync.Mutex
	requestMu     sync.Mutex
	nextMsgID     uint32
	requestFailed bool
	closed        bool
	done          chan struct{}
	childRetired  chan struct{}
	readErr       error
}

// Connect runs IKE_SA_INIT and IKE_AUTH over conn, a UDP socket connected to
// the gateway's port 4500, and returns the established session.
func Connect(ctx context.Context, conn net.Conn, gw netip.AddrPort, cfg Config) (*Session, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s := &Session{conn: conn, gw: gw, ikeIn: make(chan []byte, 16), done: make(chan struct{}), childRetired: make(chan struct{})}
	go s.read()
	hs := &handshake{cfg: cfg, tr: s, gw: gw, spiI: randomUint64(), priv: priv, childInSPI: randomSPI()}
	hs.ni = make([]byte, 32)
	_, _ = rand.Read(hs.ni)
	if err := hs.saInit(ctx); err != nil {
		s.stopReader()
		return nil, err
	}
	child, err := hs.auth(ctx)
	if err != nil {
		s.stopReader()
		return nil, err
	}
	s.child, s.keys, s.spiI, s.spiR, s.nextMsgID = child, hs.keys, hs.spiI, hs.spiR, 2
	s.peerRequests.Store(&peerRequests{keys: hs.keys, spiI: hs.spiI, spiR: hs.spiR, child: child})
	return s, nil
}

// Child returns the negotiated Child SA.
func (s *Session) Child() *Child { return s.child }

// Done closes when the session stops receiving packets from its socket.
func (s *Session) Done() <-chan struct{} { return s.done }

// ChildRetired closes when the gateway deletes the active ESP association.
func (s *Session) ChildRetired() <-chan struct{} { return s.childRetired }

// Keepalive refreshes the UDP mapping for the session (RFC 3948 section 4).
func (s *Session) Keepalive() error {
	_, err := s.conn.Write([]byte{0xff})
	return err
}

func (s *Session) writeIKE(b []byte) error {
	_, err := s.conn.Write(append([]byte{0, 0, 0, 0}, b...))
	return err
}

func (s *Session) readIKE(ctx context.Context) ([]byte, error) {
	select {
	case m := <-s.ikeIn:
		return m, nil
	case <-s.done:
		if s.readErr != nil {
			return nil, s.readErr
		}
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Session) read() {
	defer close(s.done)
	buf := make([]byte, 65535)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			s.readErr = err
			return
		}
		switch {
		case n == 1 && buf[0] == 0xff: // NAT keepalive
		case n >= 4+headerLen && buf[0]|buf[1]|buf[2]|buf[3] == 0:
			if peer := s.peerRequests.Load(); peer != nil && buf[4+19]&flagResponse == 0 {
				if err := peer.handle(s, buf[4:n]); err != nil {
					if errors.Is(err, errPeerDeletedChild) {
						close(s.childRetired)
						continue
					}
					s.readErr = err
					return
				}
				continue
			}
			m := append([]byte(nil), buf[4:n]...)
			select {
			case s.ikeIn <- m:
			default:
			}
		case n >= 8:
			select {
			case <-s.childRetired:
				continue
			default:
			}
			s.espMu.RLock()
			f := s.esp
			s.espMu.RUnlock()
			if f != nil {
				f(buf[:n])
			}
		}
	}
}

func (s *Session) stopReader() {
	_ = s.conn.Close()
	<-s.done
}

// Close deletes the IKE SA at the gateway, best effort, and closes the socket.
func (s *Session) Close() error {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	id := s.nextMsgID
	s.nextMsgID++
	s.mu.Unlock()
	defer s.stopReader()

	select {
	case <-s.childRetired:
		// Keep the cached acknowledgment available for a retransmission.
		grace := time.NewTimer(time.Second)
		defer grace.Stop()
		select {
		case <-s.done:
			return nil
		case <-grace.C:
		}
	default:
	}

	// An unanswered request occupies the peer's receive window (RFC 7296 §2.3).
	if s.requestFailed {
		return nil
	}
	select {
	case <-s.done:
		if errors.Is(s.readErr, errPeerDeletedIKE) {
			return nil
		}
	default:
	}

	del := payload{payloadDelete, []byte{protoIKE, 0, 0, 0}}
	h := header{spiI: s.spiI, spiR: s.spiR, exchange: exchangeInformational, flags: flagInitiator, msgID: id}
	var errs []error
	for _, m := range sealMessage(s.keys, h, []payload{del}, false) {
		if err := s.writeIKE(m); err != nil {
			errs = append(errs, fmt.Errorf("send delete: %w", err))
		}
	}
	// The gateway's answer is not needed: the SA is gone either way.
	wait, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, _ = s.readIKE(wait)
	return errors.Join(errs...)
}
