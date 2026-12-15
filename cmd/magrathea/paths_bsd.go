//go:build openbsd || freebsd

package main

// The default paths of OpenBSD and FreeBSD (plan 57 §4.1): the paths of macOS (the state in /var/db, the sockets in
// /var/run; `magrathea service` makes the folders at each start). Nebula takes the next free tunN (no device name).
const (
	defaultSocket             = "/var/run/magrathea-agent/agent.sock"
	defaultAgentDir           = "/var/db/magrathea"
	defaultNebulaSocket       = "/var/run/magrathea/nebula.sock"
	defaultTunDev             = ""
	defaultServerDir          = "/var/db/magrathea-server"
	defaultServerNebulaSocket = "/var/run/magrathea-server/nebula.sock"
	defaultSignerDir          = "/var/db/magrathea-signer"
	defaultSignerSocket       = "/var/run/magrathea-signer/signer.sock"
	// joinAgentDefault: `magrathea join` goes through the running agent (joinThroughAgent), as on macOS.
	joinAgentDefault = true
	// startService starts the service of the device; hasDesktop: a host without a desktop (plan 57 §1).
	startService = "magrathea install (as root)"
	hasDesktop   = false
)
