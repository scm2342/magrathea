//go:build darwin

package main

import (
	"strings"
	"testing"
)

// TestDarwinPaths (plan 51 §2): the defaults of macOS are not the paths of systemd (/run does not exist; /var/lib is
// not a path of macOS), and Nebula gets no device name (only utunN is valid).
func TestDarwinPaths(t *testing.T) {
	for _, p := range []string{defaultSocket, defaultAgentDir, defaultNebulaSocket, defaultServerDir, defaultServerNebulaSocket} {
		if strings.HasPrefix(p, "/run/") || strings.HasPrefix(p, "/var/lib/") {
			t.Errorf("%s is a path of Linux", p)
		}
	}
	if defaultTunDev != "" {
		t.Errorf("tun-dev %q: Nebula on macOS takes the next free utunN", defaultTunDev)
	}
	if serviceUsers.socketGroup != "admin" {
		t.Errorf("the socket group %q, want admin (question 380)", serviceUsers.socketGroup)
	}
}
