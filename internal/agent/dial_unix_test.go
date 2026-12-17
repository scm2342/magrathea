//go:build !windows

package agent

import (
	"context"
	"net"
)

// dialSocket connects to the agent socket at path.
func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}
