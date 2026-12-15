package nebularun

import (
	"fmt"
	"strings"

	"github.com/scm2342/magrathea/internal/gateway"
)

// pfGroup puts the Nebula device dev into the interface group of the pf rules (gateway.PFGroup) of OpenBSD and
// FreeBSD: the device is the next free tunN, and the rules use the group. run runs a system command. An error stops
// magrathea nebula (S-362): without the group no rule matches the device.
func pfGroup(dev string, run func(args ...string) ([]byte, error)) error {
	if dev == "" {
		return nil
	}
	if out, err := run("ifconfig", dev, "group", gateway.PFGroup); err != nil {
		return fmt.Errorf("the interface group %s of the pf rules for %s: %w: %s", gateway.PFGroup, dev, err,
			strings.TrimSpace(string(out)))
	}
	return nil
}
