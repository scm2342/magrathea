//go:build openbsd || freebsd

package servernode

import "testing"

// TestBSDDefaults (plan 57 §4.2): the control socket of the Nebula of the node in /var/run, no device name.
func TestBSDDefaults(t *testing.T) {
	if defaultNebulaSocket != "/var/run/magrathea-server/nebula.sock" || defaultTunDev != "" {
		t.Errorf("the Nebula socket %q, tun-dev %q", defaultNebulaSocket, defaultTunDev)
	}
}
