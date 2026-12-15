//go:build openbsd || freebsd

package agent

import (
	"strings"
	"testing"
)

// TestBSDDefaults (plan 57 §4.1, question 405): the control socket of Nebula in /var/run, no device name, and no exit
// node in use (the device says why).
func TestBSDDefaults(t *testing.T) {
	if defaultNebulaSocket != "/var/run/magrathea/nebula.sock" {
		t.Errorf("the Nebula socket %q", defaultNebulaSocket)
	}
	if defaultTunDev != "" {
		t.Errorf("tun-dev %q: Nebula takes the next free tunN", defaultTunDev)
	}
	if !strings.Contains(exitUnsupported, "no exit node") {
		t.Errorf("exitUnsupported %q: the device must say that it uses no exit node", exitUnsupported)
	}
}
