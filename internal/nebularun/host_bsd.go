//go:build openbsd || freebsd

package nebularun

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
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

// hostDevice puts the Nebula device into the interface group of the pf rules (gateway.PFGroup): the device is the
// next free tunN, and the rules use the group.
func hostDevice(l *slog.Logger, dev string) {
	if dev == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, err := syscmd.Command(ctx, "ifconfig", dev, "group", gateway.PFGroup)
	if err == nil {
		var out []byte
		if out, err = cmd.CombinedOutput(); err != nil {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if err != nil {
		l.Warn("the interface group of the pf rules not set", "device", dev, "group", gateway.PFGroup, "error", err)
		return
	}
	l.Info("the device is in the interface group of the pf rules", "device", dev, "group", gateway.PFGroup)
}
