//go:build !linux && !darwin && !openbsd && !freebsd && !windows

package agent

import (
	"errors"
	"net"
)

// peerCred is not available on this platform yet (plans/09: Linux first).
func peerCred(net.Conn) (pid, uid uint32, err error) {
	return 0, 0, errors.New("agent: the agent socket needs Linux (SO_PEERCRED)")
}
