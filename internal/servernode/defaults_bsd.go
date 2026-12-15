//go:build openbsd || freebsd

package servernode

// The defaults of OpenBSD and FreeBSD (plan 57 §4.2): the control socket in /var/run, and no device name (Nebula
// takes the next free tunN).
const (
	defaultNebulaSocket = "/var/run/magrathea-server/nebula.sock"
	defaultTunDev       = ""
)
