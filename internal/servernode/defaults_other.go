//go:build !darwin && !openbsd && !freebsd

package servernode

// The defaults of Linux and the other systems: the runtime directory of the systemd unit, the device name.
const (
	defaultNebulaSocket = "/run/magrathea-server/nebula.sock"
	defaultTunDev       = "mg-server"
)
