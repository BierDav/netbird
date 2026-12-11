//go:build !ios

package norton

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
)

const tunnelDeviceName = "utun"

func setTunnelAddress(ctx context.Context, name string, previous, address netip.Addr) error {
	output, err := exec.CommandContext(ctx, "/sbin/ifconfig", name, "inet", address.String(), address.String(), "up").CombinedOutput()
	if err != nil {
		return fmt.Errorf("configure Norton interface: %w: %s", err, output)
	}
	if !previous.IsValid() {
		// macOS needs IPv6 enabled on the interface to direct its split default routes there.
		if err := exec.CommandContext(ctx, "/sbin/ifconfig", name, "inet6", "fe80::/64").Run(); err != nil {
			return fmt.Errorf("enable IPv6 on Norton interface: %w", err)
		}
	}
	return nil
}
