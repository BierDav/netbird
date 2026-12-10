//go:build !android

package norton

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
)

const tunnelDeviceName = "nb-norton%d"

func setTunnelAddress(ctx context.Context, name string, previous, address netip.Addr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("find Norton link: %w", err)
	}
	newAddress := tunnelAddress(address)
	if err := netlink.AddrAdd(link, newAddress); err != nil {
		return fmt.Errorf("assign Norton link address: %w", err)
	}
	if previous.IsValid() {
		if err := netlink.AddrDel(link, tunnelAddress(previous)); err != nil {
			return errors.Join(fmt.Errorf("remove previous Norton address: %w", err), netlink.AddrDel(link, newAddress))
		}
		return nil
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up Norton link: %w", err)
	}
	return nil
}

func tunnelAddress(address netip.Addr) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: address.AsSlice(), Mask: net.CIDRMask(32, 32)}}
}
