package ike

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
)

const (
	prfLen     = sha256.Size
	gcmKeyLen  = 32
	gcmSaltLen = 4
	gcmIVLen   = 8
	gcmICVLen  = 16
	// fragmentPlainMax keeps every IKE datagram near 1200 bytes, below any path MTU
	// seen in practice. RFC 7383 2.5.1 suggests 1280 for IPv4 minus headers.
	fragmentPlainMax = 1100
)

func prf(key []byte, data ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// prfPlus is prf+ of RFC 7296 2.13.
func prfPlus(key, seed []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		t = prf(key, t, seed, []byte{i})
		out = append(out, t...)
	}
	return out[:n]
}

// aead is one direction of an AES-GCM-256 SA with an implicit 4-byte salt
// (RFC 4106, RFC 5282) and a counter IV.
type aead struct {
	gcm  cipher.AEAD
	salt [gcmSaltLen]byte
	iv   atomic.Uint64
}

func newAEAD(keymat []byte) (*aead, error) {
	if len(keymat) != gcmKeyLen+gcmSaltLen {
		return nil, fmt.Errorf("GCM key material is %d bytes", len(keymat))
	}
	block, err := aes.NewCipher(keymat[:gcmKeyLen])
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	a := &aead{gcm: g}
	copy(a.salt[:], keymat[gcmKeyLen:])
	return a, nil
}

// seal appends IV, ciphertext and ICV for plain to dst.
func (a *aead) seal(dst, plain, aad []byte) []byte {
	var nonce [gcmSaltLen + gcmIVLen]byte
	copy(nonce[:], a.salt[:])
	binary.BigEndian.PutUint64(nonce[gcmSaltLen:], a.iv.Add(1))
	dst = append(dst, nonce[gcmSaltLen:]...)
	return a.gcm.Seal(dst, nonce[:], plain, aad)
}

// open decrypts IV || ciphertext || ICV.
func (a *aead) open(dst, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < gcmIVLen+gcmICVLen {
		return nil, errShort
	}
	var nonce [gcmSaltLen + gcmIVLen]byte
	copy(nonce[:], a.salt[:])
	copy(nonce[gcmSaltLen:], sealed[:gcmIVLen])
	return a.gcm.Open(dst, nonce[:], sealed[gcmIVLen:], aad)
}

// ikeKeys are the keys of an IKE SA (RFC 7296 2.14). With an AEAD there are
// no SK_a keys.
type ikeKeys struct {
	d, pi, pr []byte
	out, in   *aead
}

func deriveIKEKeys(skeyseed, ni, nr []byte, spiI, spiR uint64) (*ikeKeys, error) {
	seed := append(append(append([]byte{}, ni...), nr...), spiBytes(spiI, spiR)...)
	const encLen = gcmKeyLen + gcmSaltLen
	km := prfPlus(skeyseed, seed, 3*prfLen+2*encLen)
	k := &ikeKeys{d: km[:prfLen]}
	km = km[prfLen:]
	ei, er := km[:encLen], km[encLen:2*encLen]
	km = km[2*encLen:]
	k.pi, k.pr = km[:prfLen], km[prfLen:2*prfLen]
	var err error
	if k.out, err = newAEAD(ei); err != nil {
		return nil, err
	}
	if k.in, err = newAEAD(er); err != nil {
		return nil, err
	}
	return k, nil
}

func spiBytes(spiI, spiR uint64) []byte {
	b := binary.BigEndian.AppendUint64(nil, spiI)
	return binary.BigEndian.AppendUint64(b, spiR)
}

// sealMessage encrypts inner payloads into one SK message, or into SKF
// fragments when fragment is set and the plaintext does not fit one datagram.
func sealMessage(k *ikeKeys, h header, inner []payload, fragment bool) [][]byte {
	first, plain := encodePayloads(inner)
	plain = append(plain, 0) // pad length: GCM needs no padding
	if !fragment || len(plain) <= fragmentPlainMax {
		h.next = payloadSK
		h.length = uint32(headerLen + genericHeaderLen + gcmIVLen + len(plain) + gcmICVLen)
		aad := append(h.marshal(), byte(first), 0, 0, 0)
		binary.BigEndian.PutUint16(aad[headerLen+2:], uint16(h.length-headerLen))
		return [][]byte{k.out.seal(aad, plain, aad)}
	}
	// RFC 7383 2.5: each fragment carries its own padding byte.
	data := plain[:len(plain)-1]
	total := (len(data) + fragmentPlainMax - 2) / (fragmentPlainMax - 1)
	var out [][]byte
	for i := 0; i < total; i++ {
		chunk := data[i*(fragmentPlainMax-1) : min((i+1)*(fragmentPlainMax-1), len(data))]
		chunk = append(append([]byte{}, chunk...), 0)
		next := payloadNone
		if i == 0 {
			next = first
		}
		h.next = payloadSKF
		h.length = uint32(headerLen + 8 + gcmIVLen + len(chunk) + gcmICVLen)
		aad := append(h.marshal(), byte(next), 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint16(aad[headerLen+2:], uint16(h.length-headerLen))
		binary.BigEndian.PutUint16(aad[headerLen+4:], uint16(i+1))
		binary.BigEndian.PutUint16(aad[headerLen+6:], uint16(total))
		out = append(out, k.out.seal(aad, chunk, aad))
	}
	return out
}

// fragment is one decrypted SKF payload.
type fragment struct {
	num, total int
	first      payloadType
	plain      []byte
}

var errNotEncrypted = errors.New("message has no encrypted payload")

// openMessage decrypts the SK or SKF payload of m. For SK it returns the inner
// payloads; for SKF it returns the fragment for reassembly.
func openMessage(k *ikeKeys, m []byte) (header, []payload, *fragment, error) {
	h, err := parseHeader(m)
	if err != nil {
		return h, nil, nil, err
	}
	off, typ := headerLen, h.next
	for typ != payloadSK && typ != payloadSKF {
		if typ == payloadNone {
			return h, nil, nil, errNotEncrypted
		}
		if off+genericHeaderLen > len(m) {
			return h, nil, nil, errShort
		}
		n := int(binary.BigEndian.Uint16(m[off+2:]))
		if n < genericHeaderLen || off+n > len(m) {
			return h, nil, nil, errShort
		}
		typ = payloadType(m[off])
		off += n
	}
	if off+8 > len(m) || int(binary.BigEndian.Uint16(m[off+2:])) != len(m)-off {
		return h, nil, nil, fmt.Errorf("encrypted payload is not last")
	}
	inner := payloadType(m[off])
	if typ == payloadSK {
		plain, err := k.in.open(nil, m[off+genericHeaderLen:], m[:off+genericHeaderLen])
		if err != nil {
			return h, nil, nil, fmt.Errorf("decrypt: %w", err)
		}
		plain, err = stripPadding(plain)
		if err != nil {
			return h, nil, nil, err
		}
		ps, err := decodePayloads(inner, plain)
		return h, ps, nil, err
	}
	f := &fragment{
		num:   int(binary.BigEndian.Uint16(m[off+4:])),
		total: int(binary.BigEndian.Uint16(m[off+6:])),
		first: inner,
	}
	if f.num < 1 || f.num > f.total {
		return h, nil, nil, fmt.Errorf("fragment %d of %d", f.num, f.total)
	}
	plain, err := k.in.open(nil, m[off+8:], m[:off+8])
	if err != nil {
		return h, nil, nil, fmt.Errorf("decrypt fragment: %w", err)
	}
	if f.plain, err = stripPadding(plain); err != nil {
		return h, nil, nil, err
	}
	return h, nil, f, nil
}

func stripPadding(plain []byte) ([]byte, error) {
	if len(plain) == 0 || int(plain[len(plain)-1]) >= len(plain) {
		return nil, fmt.Errorf("bad padding")
	}
	return plain[:len(plain)-1-int(plain[len(plain)-1])], nil
}

// reassembly collects the SKF fragments of one message (RFC 7383 2.6).
type reassembly struct {
	msgID uint32
	parts map[int]*fragment
	total int
}

// add stores f and returns the reassembled payloads once all have arrived.
func (r *reassembly) add(msgID uint32, f *fragment) ([]payload, bool, error) {
	if r.parts == nil || r.msgID != msgID || r.total != f.total {
		*r = reassembly{msgID: msgID, parts: map[int]*fragment{}, total: f.total}
	}
	r.parts[f.num] = f
	if len(r.parts) < r.total {
		return nil, false, nil
	}
	var plain []byte
	for i := 1; i <= r.total; i++ {
		plain = append(plain, r.parts[i].plain...)
	}
	first := r.parts[1].first
	*r = reassembly{}
	ps, err := decodePayloads(first, plain)
	return ps, true, err
}
