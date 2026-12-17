package agent

import (
	"strings"
	"testing"
)

// TestWindowsDefaults (plan 52 §3, question 419): the control pipe of Nebula, the adapter Magrathea, no device name
// in routing.json (the keeper changes nothing on the host), and no exit node in use (the device says why).
func TestWindowsDefaults(t *testing.T) {
	if defaultNebulaSocket != `\\.\pipe\ProtectedPrefix\Administrators\magrathea-nebula` {
		t.Errorf("the Nebula pipe %q", defaultNebulaSocket)
	}
	if defaultTunDev != "Magrathea" {
		t.Errorf("tun-dev %q", defaultTunDev)
	}
	if d := routingDev(defaultTunDev); d != "" {
		t.Errorf("routing.json with the device %q: the keeper would use nftables", d)
	}
	if !strings.Contains(exitUnsupported, "Windows") || !strings.Contains(exitUnsupported, "no exit node") {
		t.Errorf("exitUnsupported %q: the device must say that it uses no exit node", exitUnsupported)
	}
}
