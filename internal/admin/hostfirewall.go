package admin

import (
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// HostFirewallText is the short text of the firewall of a gateway or an exit node (release 0.41, plan 54) for the
// device lists and details: the mode when it is not managed, and the warnings. Empty: the mode managed without
// warnings, or no report. The device reports it itself (ADR-0014): information only.
func HostFirewallText(d *apiv1.Device) string {
	f := d.GetHostFirewall()
	var parts []string
	switch f.GetMode() {
	case "protect":
		parts = append(parts, "protect (the host admin sets the NAT and the forwarding)")
	case "off":
		parts = append(parts, "off (no rules of Magrathea: the host admin sets also the protections)")
	}
	for _, w := range f.GetWarnings() {
		switch w {
		case "other-drop-forward":
			parts = append(parts, "another firewall of the host can drop the forwarded traffic")
		case "other-forwarding-dropped":
			parts = append(parts, "forwarded traffic of other interfaces was dropped (magrathea nebula -forward-other permits it)")
		case "forwarding-off":
			parts = append(parts, "the IP forwarding is off")
		}
	}
	return strings.Join(parts, "; ")
}
