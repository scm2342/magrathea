//go:build !linux

package agent

import (
	"errors"
	"net"
)

// peerUID is not available on this platform yet (plans/09: Linux first).
func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("agent: the agent socket needs Linux (SO_PEERCRED)")
}
