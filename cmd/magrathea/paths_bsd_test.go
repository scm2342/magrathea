//go:build openbsd || freebsd

package main

import (
	"testing"
)

// TestBSDPaths (plan 57 §4.1): OpenBSD and FreeBSD have the paths of macOS (the state in /var/db, the sockets in
// /var/run; /run and /var/lib are paths of Linux), and Nebula gets no device name (it takes the next free tunN).
func TestBSDPaths(t *testing.T) {
	want := map[string]string{
		"socket":               "/var/run/magrathea-agent/agent.sock",
		"agent dir":            "/var/db/magrathea",
		"nebula socket":        "/var/run/magrathea/nebula.sock",
		"server dir":           "/var/db/magrathea-server",
		"server nebula socket": "/var/run/magrathea-server/nebula.sock",
		"signer dir":           "/var/db/magrathea-signer",
		"signer socket":        "/var/run/magrathea-signer/signer.sock",
	}
	got := map[string]string{
		"socket":               defaultSocket,
		"agent dir":            defaultAgentDir,
		"nebula socket":        defaultNebulaSocket,
		"server dir":           defaultServerDir,
		"server nebula socket": defaultServerNebulaSocket,
		"signer dir":           defaultSignerDir,
		"signer socket":        defaultSignerSocket,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
	if defaultTunDev != "" {
		t.Errorf("tun-dev %q: Nebula takes the next free tunN", defaultTunDev)
	}
	if !joinAgentDefault {
		t.Error("magrathea join goes through the agent of magrathea service")
	}
	if hasDesktop {
		t.Error("the BSDs are hosts without a desktop in this release (plan 57 §1)")
	}
}
