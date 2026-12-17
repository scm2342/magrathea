//go:build !darwin && !openbsd && !freebsd && !windows

package main

// The default paths of Linux and the other systems: the directories of the systemd units (StateDirectory,
// RuntimeDirectory; plans/13).
const (
	defaultSocket             = "/run/magrathea-agent/agent.sock"
	defaultAgentDir           = "/var/lib/magrathea"
	defaultNebulaSocket       = "/run/magrathea/nebula.sock"
	defaultTunDev             = "mg0"
	defaultServerDir          = "/var/lib/magrathea-server"
	defaultServerNebulaSocket = "/run/magrathea-server/nebula.sock"
	defaultSignerDir          = "/var/lib/magrathea-signer"
	defaultSignerSocket       = "/run/magrathea-signer/signer.sock"
	// joinAgentDefault: on Linux the flags of magrathea-join choose the join through the agent.
	joinAgentDefault = false
	// startService starts the service of a device without systemd (Alpine); hasDesktop: only with DISPLAY or
	// WAYLAND_DISPLAY.
	startService = "rc-service magrathea start"
	hasDesktop   = false
)
