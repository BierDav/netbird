//go:build !android

package systemops

import (
	"net/netip"

	"github.com/netbirdio/netbird/client/internal/routemanager/vars"
)

var localExitPrefixes = [...]netip.Prefix{vars.Defaultv6, vars.Defaultv4}

func (r *SysOps) addLocalExitRoute(prefix netip.Prefix, nextHop Nexthop) error {
	return addRoute(prefix, nextHop, NetbirdVPNTableID)
}

func (r *SysOps) removeLocalExitRoute(prefix netip.Prefix, nextHop Nexthop) error {
	return removeRoute(prefix, nextHop, NetbirdVPNTableID)
}
