//go:build (darwin && !ios) || (linux && !android)

package norton

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/client/internal/norton/ike"
)

const (
	tunnelMTU          = 1280
	packetHeadroom     = 80
	packetQueueSize    = 64
	connectTimeout     = 12 * time.Second
	reconnectDelay     = time.Second
	keepalivePeriod    = 20 * time.Second
	livenessPeriod     = 45 * time.Second
	livenessTimeout    = 12 * time.Second
	livenessCloseGrace = 300 * time.Millisecond
)

// Tunnel owns the local interface and the current Norton security association.
type Tunnel struct {
	device          wgbackend.TUN
	intf            *net.Interface
	cancel          context.CancelFunc
	done            chan struct{}
	closeDeviceOnce sync.Once
	closeDeviceErr  error
}

type dataSession struct {
	ike      *ike.Session
	send     func([]byte) error
	received chan []byte
}

// Open authenticates the gateway and creates an interface ready for routing.
func (g *Gateway) Open(ctx, lifetime context.Context, idle time.Duration) (*Tunnel, error) {
	if idle <= 0 {
		return nil, errors.New("idle timeout must be positive")
	}
	session, err := g.openDataSession(ctx)
	if err != nil {
		return nil, err
	}
	device, intf, err := openTunnelDevice(ctx, session.ike.Child().VirtualIP)
	if err != nil {
		return nil, errors.Join(err, session.ike.Close())
	}
	ctx, cancel := context.WithCancel(lifetime)
	t := &Tunnel{device: device, intf: intf, cancel: cancel, done: make(chan struct{})}
	go t.run(ctx, g, session, idle)
	return t, nil
}

// Interface returns the interface that receives traffic for this exit.
func (t *Tunnel) Interface() *net.Interface { return t.intf }

// Close stops the Norton session and releases its local interface.
func (t *Tunnel) Close() error {
	t.cancel()
	err := t.closeDevice()
	<-t.done
	return err
}

func (t *Tunnel) closeDevice() error {
	t.closeDeviceOnce.Do(func() {
		t.closeDeviceErr = t.device.Close()
	})
	return t.closeDeviceErr
}

func (g *Gateway) openDataSession(ctx context.Context) (*dataSession, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	session, err := g.Connect(ctx)
	if err != nil {
		return nil, err
	}
	received := make(chan []byte, packetQueueSize)
	send, err := session.BindPackets(func(packet []byte) {
		select {
		case received <- packet:
		default:
		}
	})
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	return &dataSession{ike: session, send: send, received: received}, nil
}

func closeDataSession(session *dataSession) {
	if session != nil {
		if err := session.ike.Close(); err != nil {
			log.Debugf("close Norton session: %v", err)
		}
	}
}

func (t *Tunnel) run(ctx context.Context, gateway *Gateway, session *dataSession, idle time.Duration) {
	defer close(t.done)
	packets := make(chan []byte, packetQueueSize)
	readerDone := make(chan struct{})
	eventsDone := make(chan struct{})
	go func() {
		defer close(eventsDone)
		// The native interface listeners can block if nobody consumes their events.
		for range t.device.Events() {
		}
	}()
	go readTunnelPackets(ctx, t.device, packets, readerDone)
	defer func() {
		if err := t.closeDevice(); err != nil {
			log.Debugf("close Norton interface: %v", err)
		}
		<-readerDone
		<-eventsDone
	}()

	address := session.ike.Child().VirtualIP
	connected := session.received
	sessionDone := session.ike.Done()
	childRetired := session.ike.ChildRetired()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	keepalive := time.NewTimer(keepalivePeriod)
	defer keepalive.Stop()
	liveness := time.NewTimer(livenessPeriod)
	defer liveness.Stop()
	var probeResult <-chan error
	var cancelProbe context.CancelFunc
	var retryAt time.Time
	disconnect := func() {
		if cancelProbe != nil {
			grace := time.NewTimer(livenessCloseGrace)
			var probeErr error
			select {
			case probeErr = <-probeResult:
			case <-grace.C:
				cancelProbe()
				probeErr = <-probeResult
			}
			grace.Stop()
			if probeErr != nil && !errors.Is(probeErr, context.Canceled) {
				log.Debugf("Norton gateway liveness during shutdown: %v", probeErr)
			}
			cancelProbe()
			probeResult, cancelProbe = nil, nil
		}
		closeDataSession(session)
		session, connected, sessionDone, childRetired = nil, nil, nil, nil
		timer.Stop()
		keepalive.Stop()
		liveness.Stop()
	}
	defer disconnect()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			disconnect()
		case <-sessionDone:
			disconnect()
			retryAt = time.Now().Add(reconnectDelay)
		case <-childRetired:
			disconnect()
		case <-liveness.C:
			// Give a pending exchange time to finish before sending DELETE.
			probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), livenessTimeout)
			result := make(chan error, 1)
			probeResult, cancelProbe = result, cancel
			go func(association *ike.Session) { result <- association.CheckLiveness(probeCtx) }(session.ike)
		case err := <-probeResult:
			cancelProbe()
			probeResult, cancelProbe = nil, nil
			if err != nil {
				log.Debugf("Norton gateway liveness: %v", err)
				disconnect()
				retryAt = time.Now().Add(reconnectDelay)
				continue
			}
			liveness.Reset(livenessPeriod)
		case <-keepalive.C:
			if err := session.ike.Keepalive(); err != nil {
				log.Debugf("send Norton NAT keepalive: %v", err)
				disconnect()
				retryAt = time.Now().Add(reconnectDelay)
				continue
			}
			keepalive.Reset(keepalivePeriod)
		case packet := <-connected:
			if probeResult == nil {
				liveness.Reset(livenessPeriod)
			}
			buf := make([]byte, packetHeadroom+len(packet))
			copy(buf[packetHeadroom:], packet)
			if _, err := t.device.Write([][]byte{buf}, packetHeadroom); err != nil {
				if ctx.Err() == nil {
					log.Debugf("write Norton interface: %v", err)
				}
				continue
			}
			timer.Reset(idle)
		case packet, ok := <-packets:
			if !ok {
				return
			}
			if session == nil {
				if time.Now().Before(retryAt) {
					continue
				}
				var err error
				session, err = gateway.openDataSession(ctx)
				if err != nil {
					log.Debugf("reopen Norton session: %v", err)
					retryAt = time.Now().Add(reconnectDelay)
					continue
				}
				if newAddress := session.ike.Child().VirtualIP; newAddress != address {
					if err := setTunnelAddress(ctx, t.intf.Name, address, newAddress); err != nil {
						log.Debugf("update Norton interface address: %v", err)
						closeDataSession(session)
						session = nil
						retryAt = time.Now().Add(reconnectDelay)
						continue
					}
					address = newAddress
				}
				connected = session.received
				sessionDone = session.ike.Done()
				childRetired = session.ike.ChildRetired()
				timer.Reset(idle)
				keepalive.Reset(keepalivePeriod)
				liveness.Reset(livenessPeriod)
			}
			// Packets queued before an address change must not leave with the old lease.
			if netip.AddrFrom4([4]byte(packet[12:16])) != address {
				continue
			}
			if err := session.send(packet); err != nil {
				log.Debugf("send Norton tunnel packet: %v", err)
				disconnect()
				retryAt = time.Now().Add(reconnectDelay)
				continue
			}
			timer.Reset(idle)
			keepalive.Reset(keepalivePeriod)
		}
	}
}

func readTunnelPackets(ctx context.Context, device wgbackend.TUN, packets chan<- []byte, done chan<- struct{}) {
	defer close(done)
	defer close(packets)
	buffers := make([][]byte, device.BatchSize())
	for i := range buffers {
		buffers[i] = make([]byte, packetHeadroom+tunnelMTU)
	}
	sizes := make([]int, len(buffers))
	for ctx.Err() == nil {
		count, err := device.Read(buffers, sizes, packetHeadroom)
		if err != nil {
			if ctx.Err() == nil {
				log.Debugf("read Norton interface: %v", err)
			}
			return
		}
		for i := range count {
			packet := buffers[i][packetHeadroom : packetHeadroom+sizes[i]]
			if len(packet) < 20 || packet[0]>>4 != 4 {
				continue
			}
			select {
			case packets <- append([]byte(nil), packet...):
			default:
			}
		}
	}
}

func openTunnelDevice(ctx context.Context, address netip.Addr) (wgbackend.TUN, *net.Interface, error) {
	device, err := wgbackend.CreateTUN(tunnelDeviceName, tunnelMTU)
	if err != nil {
		return nil, nil, fmt.Errorf("create Norton interface: %w", err)
	}
	name, err := device.Name()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("get Norton interface name: %w", err), device.Close())
	}
	if err := setTunnelAddress(ctx, name, netip.Addr{}, address); err != nil {
		return nil, nil, errors.Join(err, device.Close())
	}
	intf, err := net.InterfaceByName(name)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("find Norton interface: %w", err), device.Close())
	}
	return device, intf, nil
}
