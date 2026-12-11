//go:build (darwin && !ios) || (linux && !android)

package routemanager

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/netbirdio/netbird/client/internal/norton"
	"github.com/netbirdio/netbird/client/internal/routemanager/systemops"
	"github.com/netbirdio/netbird/client/internal/routemanager/vars"
	"github.com/netbirdio/netbird/client/netevents"
	"github.com/netbirdio/netbird/route"
)

const (
	nortonCertEnv  = "NB_NORTON_DEVICE_CERT_FILE"
	nortonKeyEnv   = "NB_NORTON_DEVICE_KEY_FILE"
	nortonIdle     = 5 * time.Minute
	nortonViennaID = route.NetID("Norton · Vienna")
)

func configuredLocalExit(sysOps *systemops.SysOps, events *netevents.Manager) (*localExit, error) {
	certPath, keyPath := os.Getenv(nortonCertEnv), os.Getenv(nortonKeyEnv)
	if certPath == "" && keyPath == "" {
		return nil, errLocalExitUnavailable
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("set both %s and %s", nortonCertEnv, nortonKeyEnv)
	}
	cert, err := readNortonCredential(certPath, false)
	if err != nil {
		return nil, fmt.Errorf("read Norton device certificate: %w", err)
	}
	key, err := readNortonCredential(keyPath, true)
	if err != nil {
		return nil, fmt.Errorf("read Norton device key: %w", err)
	}
	defer clear(key)
	device, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("load Norton device identity: %w", err)
	}
	return &localExit{
		addRoutes: sysOps.AddLocalExit,
		route: &route.Route{
			NetID:         nortonViennaID,
			Network:       vars.Defaultv4,
			NetworkType:   route.IPv4Network,
			SkipAutoApply: true,
		},
		open: func(ctx, lifetime context.Context) (localExitTunnel, error) {
			lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			gateway, err := norton.Vienna(lookupCtx, device, events)
			if err != nil {
				return nil, err
			}
			return gateway.Open(ctx, lifetime, nortonIdle)
		},
	}, nil
}

func readNortonCredential(path string, private bool) ([]byte, error) {
	const maxSize = 64 << 10
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG || (info.Uid != 0 && info.Uid != uint32(os.Geteuid())) || info.Mode&022 != 0 {
		return nil, errors.New("credential must be a regular file writable only by its trusted owner")
	}
	if private && info.Mode&077 != 0 {
		return nil, errors.New("device key must be accessible only to its owner")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || len(data) > maxSize {
		clear(data)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("credential exceeds size limit")
	}
	return data, nil
}
