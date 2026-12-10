package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	espHeaderLen   = 8
	nextHeaderV4   = 4
	nextHeaderNone = 59
	replayWindow   = 64
)

var (
	errReplay   = errors.New("replayed or stale ESP sequence number")
	errSeqWrap  = errors.New("ESP sequence number exhausted")
	errWrongSPI = errors.New("ESP SPI does not belong to this SA")
)

// ESP encrypts and decrypts tunnel-mode ESP for one Child SA (RFC 4303,
// AES-GCM per RFC 4106, no extended sequence numbers).
type ESP struct {
	outSPI uint32
	out    *aead
	seq    atomic.Uint64

	inSPI  uint32
	in     *aead
	mu     sync.Mutex
	top    uint32
	bitmap uint64
}

// NewESP returns the data path of c.
func NewESP(c *Child) (*ESP, error) {
	out, err := newAEAD(c.OutKey)
	if err != nil {
		return nil, err
	}
	in, err := newAEAD(c.InKey)
	if err != nil {
		return nil, err
	}
	return &ESP{outSPI: c.OutSPI, out: out, inSPI: c.InSPI, in: in}, nil
}

// Seal wraps an IPv4 packet into an ESP datagram appended to dst.
func (e *ESP) Seal(dst, packet []byte) ([]byte, error) {
	seq := e.seq.Add(1)
	if seq > 0xffffffff {
		return nil, errSeqWrap
	}
	hdr := binary.BigEndian.AppendUint32(nil, e.outSPI)
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(seq))
	pad := (4 - (len(packet)+2)%4) % 4
	plain := make([]byte, 0, len(packet)+pad+2)
	plain = append(plain, packet...)
	for i := 1; i <= pad; i++ {
		plain = append(plain, byte(i))
	}
	plain = append(plain, byte(pad), nextHeaderV4)
	dst = append(dst, hdr...)
	return e.out.seal(dst, plain, hdr), nil
}

// Open authenticates and decrypts an ESP datagram and returns the inner
// packet, appended to dst. It returns nil without error for padding-only
// (next header 59) packets.
func (e *ESP) Open(dst, datagram []byte) ([]byte, error) {
	if len(datagram) < espHeaderLen+gcmIVLen+gcmICVLen {
		return nil, errShort
	}
	if binary.BigEndian.Uint32(datagram) != e.inSPI {
		return nil, errWrongSPI
	}
	seq := binary.BigEndian.Uint32(datagram[4:])
	if !e.fresh(seq) {
		return nil, errReplay
	}
	plain, err := e.in.open(dst, datagram[espHeaderLen:], datagram[:espHeaderLen])
	if err != nil {
		return nil, fmt.Errorf("ESP: %w", err)
	}
	if !e.accept(seq) {
		return nil, errReplay
	}
	if len(plain) < 2 {
		return nil, errShort
	}
	nh, pad := plain[len(plain)-1], int(plain[len(plain)-2])
	if pad+2 > len(plain) {
		return nil, errors.New("ESP padding longer than payload")
	}
	if nh == nextHeaderNone {
		return nil, nil
	}
	if nh != nextHeaderV4 {
		return nil, fmt.Errorf("ESP next header %d", nh)
	}
	return plain[:len(plain)-2-pad], nil
}

// fresh is the anti-replay pre-check of RFC 4303 3.4.3, before decryption.
func (e *ESP) fresh(seq uint32) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if seq == 0 {
		return false
	}
	if seq > e.top {
		return true
	}
	d := e.top - seq
	return d < replayWindow && e.bitmap&(1<<d) == 0
}

// accept records seq after a successful decryption.
func (e *ESP) accept(seq uint32) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if seq > e.top {
		shift := seq - e.top
		if shift >= replayWindow {
			e.bitmap = 0
		} else {
			e.bitmap <<= shift
		}
		e.bitmap |= 1
		e.top = seq
		return true
	}
	d := e.top - seq
	if d >= replayWindow || e.bitmap&(1<<d) != 0 {
		return false
	}
	e.bitmap |= 1 << d
	return true
}
