//go:build !darwin && !openbsd && !freebsd

package agent

// The defaults of Linux and the other systems: the runtime directory of the systemd unit, the device name.
const (
	defaultNebulaSocket = "/run/magrathea/nebula.sock"
	defaultTunDev       = "mg0"
)

// exitUnsupported is the reason why this platform uses no exit node (empty: it can).
var exitUnsupported = ""
