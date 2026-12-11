package routemanager

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/routemanager/client"
	"github.com/netbirdio/netbird/client/internal/routeselector"
	"github.com/netbirdio/netbird/client/internal/statemanager"
	"github.com/netbirdio/netbird/route"
)

type testLocalExitTunnel struct {
	close func() error
}

func (t testLocalExitTunnel) Interface() *net.Interface { return &net.Interface{} }

func (t testLocalExitTunnel) Close() error { return t.close() }

func TestLocalExitSelectionPreservesPeerRoutes(t *testing.T) {
	m := newPartialFailureTestManager()
	const localID route.NetID = "Norton · Vienna"
	var lifecycle []string
	m.localExit = &localExit{
		route: exitRoute(string(localID), "", true),
		open: func(context.Context, context.Context) (localExitTunnel, error) {
			lifecycle = append(lifecycle, "open tunnel")
			return testLocalExitTunnel{close: func() error {
				lifecycle = append(lifecycle, "close tunnel")
				return nil
			}}, nil
		},
		addRoutes: func(*net.Interface) (func() error, error) {
			lifecycle = append(lifecycle, "add defaults")
			return func() error {
				lifecycle = append(lifecycle, "remove defaults")
				return nil
			}, nil
		},
	}
	m.updateRouteSelectorFromManagement(m.clientRoutes)
	assert.False(t, m.routeSelector.IsSelected(localID), "the local exit should start deselected")

	require.NoError(t, m.SelectRoutes(t.Context(), []route.NetID{localID}, true))
	assert.True(t, m.routeSelector.IsSelected(localID), "Vienna should be selected")
	assert.Len(t, m.GetSelectedClientRoutes(), 2, "both routes remain available to NetBird DNS")
	assert.Len(t, m.activeRoutes, 2, "both peer routes remain installed")

	require.NoError(t, m.DeselectRoutes([]route.NetID{localID}))
	assert.False(t, m.routeSelector.IsSelected(localID), "Vienna should be deselected")
	assert.Len(t, m.activeRoutes, 2, "deselection should preserve peer routes")
	assert.Equal(t, []string{"open tunnel", "add defaults", "remove defaults", "close tunnel"}, lifecycle,
		"default routes must exist only while the interface is available")
}

func TestLocalExitSelectionRollsBackOnRouteFailure(t *testing.T) {
	m := newPartialFailureTestManager()
	const localID route.NetID = "Norton · Vienna"
	installErr := errors.New("install exit routes")
	closed := false
	m.localExit = &localExit{
		route: exitRoute(string(localID), "", true),
		open: func(context.Context, context.Context) (localExitTunnel, error) {
			return testLocalExitTunnel{close: func() error { closed = true; return nil }}, nil
		},
		addRoutes: func(*net.Interface) (func() error, error) { return nil, installErr },
	}
	m.updateRouteSelectorFromManagement(m.clientRoutes)
	require.NoError(t, m.SelectRoutes(t.Context(), []route.NetID{"lan", "other"}, false))

	require.ErrorIs(t, m.SelectRoutes(t.Context(), []route.NetID{localID}, false), installErr)
	assert.True(t, closed, "a failed install should close the new tunnel")
	assert.False(t, m.routeSelector.IsSelected(localID), "a failed install should restore the selection")
	assert.Len(t, m.activeRoutes, 2, "rollback should restore both peer routes")
}

func TestLocalExitRestoreFailureDeselectsExit(t *testing.T) {
	m := newPartialFailureTestManager()
	t.Cleanup(func() { m.stopObsoleteClients(nil) })
	const localID route.NetID = "Norton · Vienna"
	const managedID route.NetID = "managed"
	const managedRouteID route.HAUniqueID = "managed|0.0.0.0/0"
	statePath := filepath.Join(t.TempDir(), "state.json")
	m.stateManager = statemanager.New(statePath)
	m.stateManager.RegisterState((*SelectorState)(nil))
	m.clientRoutes[managedRouteID] = []*route.Route{exitRoute(string(managedID), "p3", false)}
	m.clientNetworks[managedRouteID] = client.NewWatcher(client.WatcherConfig{Context: t.Context()})
	openErr := errors.New("gateway unavailable")
	m.localExit = &localExit{
		route: exitRoute(string(localID), "", true),
		open:  func(context.Context, context.Context) (localExitTunnel, error) { return nil, openErr },
	}
	require.NoError(t, m.routeSelector.SelectRoutes([]route.NetID{localID}, true, []route.NetID{localID}))

	require.ErrorIs(t, m.UpdateRoutes(1, nil, m.clientRoutes, false), openErr)
	assert.False(t, m.routeSelector.IsSelected(localID), "a failed restore must be shown as deselected")
	assert.Contains(t, m.GetSelectedClientRoutes(), managedRouteID, "the failed restore must allow management to auto-apply a newly available exit")
	assert.Len(t, m.GetSelectedClientRoutes(), 3, "the failed restore must preserve the two ordinary peer routes")
	stored := statemanager.New(statePath)
	stored.RegisterState((*SelectorState)(nil))
	require.NoError(t, stored.LoadState((*SelectorState)(nil)))
	selection, ok := stored.GetState((*SelectorState)(nil)).(*SelectorState)
	require.True(t, ok, "the recovery must write the updated selector to disk")
	assert.False(t, (*routeselector.RouteSelector)(selection).IsSelected(localID), "Vienna must stay deselected on the next restart")
}

func TestLocalExitActivationCancellationRollsBackRoutes(t *testing.T) {
	m := newPartialFailureTestManager()
	const localID route.NetID = "Norton · Vienna"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var removed, closed bool
	m.localExit = &localExit{
		route: exitRoute(string(localID), "", true),
		open: func(context.Context, context.Context) (localExitTunnel, error) {
			return testLocalExitTunnel{close: func() error { closed = true; return nil }}, nil
		},
		addRoutes: func(*net.Interface) (func() error, error) {
			cancel()
			return func() error { removed = true; return nil }, nil
		},
	}
	m.updateRouteSelectorFromManagement(m.clientRoutes)

	require.ErrorIs(t, m.SelectRoutes(ctx, []route.NetID{localID}, true), context.Canceled)
	assert.True(t, removed, "cancellation during installation must remove the exit routes")
	assert.True(t, closed, "cancellation during installation must close the tunnel")
	assert.False(t, m.routeSelector.IsSelected(localID), "a canceled activation must restore the selection")
}
