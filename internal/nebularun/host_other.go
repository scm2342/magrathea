//go:build !openbsd && !freebsd

package nebularun

import (
	"log/slog"

	"github.com/scm2342/magrathea/internal/gateway"
)

// firewallDefault is the default firewall mode of magrathea nebula (plan 54).
const firewallDefault = gateway.ModeManaged

// hostMode: Linux has all modes (macOS has no keeper of the firewall: the mode has no effect).
func hostMode(string) error { return nil }

// hostForwarding: the keeper of Linux reads /proc/sys; macOS has no status.
func hostForwarding() func() (bool, bool, error) { return nil }

// hostDevice: nothing (the interface groups are for the pf rules of OpenBSD and FreeBSD).
func hostDevice(*slog.Logger, string) error { return nil }
