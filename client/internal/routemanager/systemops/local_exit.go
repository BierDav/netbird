//go:build (darwin && !ios) || (linux && !android)

package systemops

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	nbnet "github.com/netbirdio/netbird/client/net"
)

// AddLocalExit installs the default routes for a local tunnel and returns their cleanup function.
func (r *SysOps) AddLocalExit(intf *net.Interface) (func() error, error) {
	if intf == nil {
		return nil, errors.New("missing local exit interface")
	}
	if nbnet.CustomRoutingDisabled() || !nbnet.AdvancedRouting() {
		return nil, errors.New("local exits require advanced routing")
	}
	// The local exit only carries IPv4. Route IPv6 to the same interface so
	// that it cannot fall back to the underlay while this exit is selected.
	nextHop := Nexthop{Intf: intf}
	var installed []netip.Prefix
	cleanup := func() error {
		var result error
		for i := len(installed) - 1; i >= 0; i-- {
			prefix := installed[i]
			if err := r.removeLocalExitRoute(prefix, nextHop); err != nil &&
				!errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENOENT) {
				result = errors.Join(result, fmt.Errorf("remove local exit route %s: %w", prefix, err))
			}
		}
		return result
	}
	for _, prefix := range localExitPrefixes {
		if err := r.addLocalExitRoute(prefix, nextHop); err != nil {
			return nil, errors.Join(fmt.Errorf("add local exit route %s: %w", prefix, err), cleanup())
		}
		installed = append(installed, prefix)
	}
	return cleanup, nil
}
