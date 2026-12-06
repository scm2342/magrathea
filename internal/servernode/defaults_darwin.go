//go:build darwin

package servernode

// The defaults of macOS (plan 51 §2): the control socket in /var/run, and no device name (Nebula takes the next
// free utunN).
const (
	defaultNebulaSocket = "/var/run/magrathea-server/nebula.sock"
	defaultTunDev       = ""
)
