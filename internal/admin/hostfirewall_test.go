package admin

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestHostFirewallText (release 0.41, plan 54): the short text of the firewall of a gateway or an exit node for the
// device lists; empty for the mode managed without warnings.
func TestHostFirewallText(t *testing.T) {
	for _, c := range []struct {
		f    *apiv1.HostFirewall
		want string
	}{
		{nil, ""},
		{&apiv1.HostFirewall{Mode: "managed"}, ""},
		{&apiv1.HostFirewall{Mode: "managed", Warnings: []string{"other-drop-forward"}},
			"another firewall of the host can drop the forwarded traffic"},
		{&apiv1.HostFirewall{Mode: "protect", Warnings: []string{"forwarding-off"}},
			"protect (the host admin sets the NAT and the forwarding); the IP forwarding is off"},
		{&apiv1.HostFirewall{Mode: "off", Warnings: []string{"other-forwarding-dropped"}},
			"off (no rules of Magrathea: the host admin sets also the protections); " +
				"forwarded traffic of other interfaces was dropped (magrathea nebula -forward-other permits it)"},
	} {
		if got := HostFirewallText(&apiv1.Device{HostFirewall: c.f}); got != c.want {
			t.Errorf("%v: %q, want %q", c.f, got, c.want)
		}
	}
}
