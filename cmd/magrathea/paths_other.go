//go:build !darwin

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
)
