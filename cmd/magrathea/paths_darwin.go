//go:build darwin

package main

// The default paths of macOS (plan 51 §2): the state in /var/db, the sockets in /var/run (launchd makes no runtime
// directory: `magrathea service` makes them at each start). Nebula takes the next free utunN (no device name).
const (
	defaultSocket             = "/var/run/magrathea-agent/agent.sock"
	defaultAgentDir           = "/var/db/magrathea"
	defaultNebulaSocket       = "/var/run/magrathea/nebula.sock"
	defaultTunDev             = ""
	defaultServerDir          = "/var/db/magrathea-server"
	defaultServerNebulaSocket = "/var/run/magrathea-server/nebula.sock"
	defaultSignerDir          = "/var/db/magrathea-signer"
	defaultSignerSocket       = "/var/run/magrathea-signer/signer.sock"
	// joinAgentDefault: `magrathea join` goes through the running agent (joinThroughAgent).
	joinAgentDefault = true
	// startService starts the service of the device; hasDesktop: `open` shows a link in the browser.
	startService = "sudo magrathea install"
	hasDesktop   = true
)
