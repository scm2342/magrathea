//go:build !windows

package devclient

import (
	"context"
	"net"
)

// dialAgent connects to the agent socket at path.
func dialAgent(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}
