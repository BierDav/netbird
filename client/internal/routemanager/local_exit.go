package routemanager

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/netbirdio/netbird/route"
)

var errLocalExitUnavailable = errors.New("local exit is unavailable")

// localExit is owned by the route manager and guarded by its mutex.
type localExit struct {
	route       *route.Route
	open        func(activation, lifetime context.Context) (localExitTunnel, error)
	addRoutes   func(*net.Interface) (func() error, error)
	tunnel      localExitTunnel
	removeRoute func() error
}

type localExitTunnel interface {
	io.Closer
	Interface() *net.Interface
}

func (m *DefaultManager) localExitAvailableLocked(networks route.HAMap) bool {
	if m.localExit == nil {
		return false
	}
	id := m.localExit.route.NetID
	for key := range networks {
		if key.NetID() == id {
			return false
		}
	}
	return true
}

func (m *DefaultManager) localExitSelectedLocked(networks route.HAMap) bool {
	if !m.localExitAvailableLocked(networks) {
		return false
	}
	id := m.localExit.route.NetID
	return m.routeSelector.HasUserSelectionForRoute(id) && m.routeSelector.IsSelected(id)
}

func (e *localExit) start(ctx, lifetime context.Context) error {
	if e.tunnel != nil {
		return nil
	}
	activation, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(lifetime, cancel)
	defer stop()
	if err := errors.Join(activation.Err(), lifetime.Err()); err != nil {
		return err
	}
	tunnel, err := e.open(activation, lifetime)
	if err != nil {
		return fmt.Errorf("open local exit: %w", err)
	}
	if err := errors.Join(activation.Err(), lifetime.Err()); err != nil {
		return errors.Join(err, tunnel.Close())
	}
	removeRoutes, err := e.addRoutes(tunnel.Interface())
	if err != nil {
		return errors.Join(err, tunnel.Close())
	}
	if err := errors.Join(activation.Err(), lifetime.Err()); err != nil {
		return errors.Join(err, removeRoutes(), tunnel.Close())
	}
	e.tunnel, e.removeRoute = tunnel, removeRoutes
	return nil
}

func (e *localExit) stop() error {
	if e == nil || e.tunnel == nil {
		return nil
	}
	// Remove the routes while the interface still exists.
	routeErr := e.removeRoute()
	closeErr := e.tunnel.Close()
	e.tunnel, e.removeRoute = nil, nil
	return errors.Join(routeErr, closeErr)
}
