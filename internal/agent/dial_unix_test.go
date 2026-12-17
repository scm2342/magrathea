//go:build !windows

package agent

import (
	"context"
	"net"
	"path/filepath"
)

// dialSocket connects to the agent socket at path.
func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

// nebulaSocketPath is a control socket of Nebula for a test: a file in dir.
func nebulaSocketPath(_ interface{ Name() string }, dir string) string {
	return filepath.Join(dir, "neb.sock")
}
