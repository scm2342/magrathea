//go:build !darwin

package agent

// The defaults of Linux and the other systems: the runtime directory of the systemd unit, the device name.
const (
	defaultNebulaSocket = "/run/magrathea/nebula.sock"
	defaultTunDev       = "mg0"
)
