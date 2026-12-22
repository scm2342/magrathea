//go:build !linux

package serviceid

import (
	"errors"
	"fmt"
	"net"
)

// The proxies of the services run only on Linux.
func supported() error {
	return fmt.Errorf("serviceid: the peer credential check is only on Linux: %w", errors.ErrUnsupported)
}

func peerUID(*net.UnixConn) (int, error) { return 0, supported() }
