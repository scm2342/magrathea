//go:build openbsd || freebsd

package nebularun

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sys/unix"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/syscmd"
)

// firewallDefault: Magrathea does not change pf on OpenBSD and FreeBSD (question 442, plan 57 step e).
const firewallDefault = gateway.ModeOff

// hostMode accepts only the mode off: the host admin enters the pf rules (magrathea gateway rules -format pf).
func hostMode(mode string) error {
	if mode != gateway.ModeOff {
		return fmt.Errorf("the firewall mode %s needs Linux; on this system the mode is off, and the host admin "+
			"enters the pf rules (magrathea gateway rules -format pf)", mode)
	}
	return nil
}

// hostForwarding reads the forwarding of IPv4 and IPv6 for the status of the keeper.
func hostForwarding() func() (bool, bool, error) {
	return func() (bool, bool, error) {
		v4, err := unix.SysctlUint32("net.inet.ip.forwarding")
		if err != nil {
			return false, false, err
		}
		v6, err := unix.SysctlUint32("net.inet6.ip6.forwarding")
		if err != nil {
			return false, false, err
		}
		return v4 != 0, v6 != 0, nil
	}
}

// hostDevice puts the Nebula device into the interface group of the pf rules (pfGroup).
func hostDevice(l *slog.Logger, dev string) error {
	err := pfGroup(dev, func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd, err := syscmd.Command(ctx, args[0], args[1:]...)
		if err != nil {
			return nil, err
		}
		return cmd.CombinedOutput()
	})
	if err == nil && dev != "" {
		l.Info("the device is in the interface group of the pf rules", "device", dev, "group", gateway.PFGroup)
	}
	return err
}
