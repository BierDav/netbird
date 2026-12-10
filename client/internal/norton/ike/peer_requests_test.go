package ike

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSessionRespondsToPeerLiveness(t *testing.T) {
	const initiatorSPI, responderSPI = 1, 2
	keys, err := deriveIKEKeys(make([]byte, prfLen), make([]byte, 32), make([]byte, 32), initiatorSPI, responderSPI)
	require.NoError(t, err)
	responderKeys := &ikeKeys{in: keys.out, out: keys.in}
	client, gateway := net.Pipe()
	session := &Session{conn: client, ikeIn: make(chan []byte, 16), done: make(chan struct{}), childRetired: make(chan struct{})}
	child := &Child{InSPI: 301, OutSPI: 302}
	session.peerRequests.Store(&peerRequests{keys: keys, spiI: initiatorSPI, spiR: responderSPI, child: child})
	go session.read()
	t.Cleanup(func() {
		_ = gateway.Close()
		session.stopReader()
	})
	require.NoError(t, gateway.SetWriteDeadline(time.Now().Add(5*time.Second)))

	probe := func(id uint32, inner ...payload) []byte {
		h := header{spiI: initiatorSPI, spiR: responderSPI, exchange: exchangeInformational, msgID: id}
		return append([]byte{0, 0, 0, 0}, sealMessage(responderKeys, h, inner, false)[0]...)
	}
	readResponse := func() []byte {
		t.Helper()
		require.NoError(t, gateway.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 256)
		n, err := gateway.Read(buf)
		require.NoError(t, err)
		require.Greater(t, n, 4, "response must contain an IKE message")
		require.Equal(t, []byte{0, 0, 0, 0}, buf[:4], "response must have a non-ESP marker")
		return buf[4:n]
	}
	writeProbe := func(message []byte) {
		t.Helper()
		_, err := gateway.Write(message)
		require.NoError(t, err)
	}

	first := probe(0)
	forged := append([]byte(nil), first...)
	forged[len(forged)-1] ^= 1
	writeProbe(forged)
	require.NoError(t, gateway.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = gateway.Read(make([]byte, 256))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded, "a probe with an invalid tag must receive no reply")

	writeProbe(first)
	response := readResponse()
	h, payloads, fragment, err := openMessage(responderKeys, response)
	require.NoError(t, err)
	require.Equal(t, uint8(flagInitiator|flagResponse), h.flags, "the initiator must send an IKE response")
	require.Equal(t, exchangeInformational, h.exchange, "the response must match the request exchange")
	require.Zero(t, h.msgID, "the first response must echo request ID zero")
	require.Empty(t, payloads, "liveness acknowledgment must have no inner payloads")
	require.Nil(t, fragment, "liveness acknowledgment must be unfragmented")

	writeProbe(first)
	require.Equal(t, response, readResponse(), "a retransmission must receive the original ciphertext")
	writeProbe(probe(1))
	h, _, _, err = openMessage(responderKeys, readResponse())
	require.NoError(t, err)
	require.Equal(t, uint32(1), h.msgID, "retransmission must leave the next request ID unchanged")

	unknownSPI := binary.BigEndian.AppendUint32([]byte{protoESP, 4, 0, 1}, 303)
	writeProbe(probe(2, payload{payloadDelete, unknownSPI}))
	h, payloads, _, err = openMessage(responderKeys, readResponse())
	require.NoError(t, err)
	require.Equal(t, uint32(2), h.msgID, "DELETE acknowledgment must match the request")
	require.Empty(t, payloads, "an unmatched SPI must receive an empty acknowledgment")
	select {
	case <-session.ChildRetired():
		t.Fatal("an unmatched SPI retired the active Child SA")
	default:
	}

	deleteBody := binary.BigEndian.AppendUint32([]byte{protoESP, 4, 0, 1}, child.OutSPI)
	deleteRequest := probe(3, payload{payloadDelete, deleteBody})
	writeProbe(deleteRequest)
	response = readResponse()
	h, payloads, fragment, err = openMessage(responderKeys, response)
	require.NoError(t, err)
	require.Equal(t, uint32(3), h.msgID, "the unmatched DELETE must advance the receive window")
	require.Nil(t, fragment, "DELETE acknowledgment must be unfragmented")
	pairedDelete := binary.BigEndian.AppendUint32([]byte{protoESP, 4, 0, 1}, child.InSPI)
	require.Equal(t, []payload{{payloadDelete, pairedDelete}}, payloads, "DELETE acknowledgment must name the client's inbound SPI")
	select {
	case <-session.ChildRetired():
	case <-time.After(time.Second):
		t.Fatal("deleting the active Child SA must retire the data path")
	}
	writeProbe(deleteRequest)
	require.Equal(t, response, readResponse(), "the IKE reader must replay the cached acknowledgment after Child SA retirement")
}
