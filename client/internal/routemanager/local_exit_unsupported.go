//go:build (!darwin || ios) && (!linux || android)

package routemanager

import (
	"github.com/netbirdio/netbird/client/internal/routemanager/systemops"
	"github.com/netbirdio/netbird/client/netevents"
)

func configuredLocalExit(*systemops.SysOps, *netevents.Manager) (*localExit, error) {
	return nil, errLocalExitUnavailable
}
