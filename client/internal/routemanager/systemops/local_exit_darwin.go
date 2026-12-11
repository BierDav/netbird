//go:build !ios

package systemops

import "net/netip"

var localExitPrefixes = [...]netip.Prefix{splitDefaultv6_1, splitDefaultv6_2, splitDefaultv4_1, splitDefaultv4_2}

func (r *SysOps) addLocalExitRoute(prefix netip.Prefix, nextHop Nexthop) error {
	return r.addToRouteTable(prefix, nextHop)
}

func (r *SysOps) removeLocalExitRoute(prefix netip.Prefix, nextHop Nexthop) error {
	return r.removeFromRouteTable(prefix, nextHop)
}
