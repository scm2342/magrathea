package agent

import (
	"context"
	"net"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// dialSocket connects to the pipe of the agent for the path (ADR-0088).
func dialSocket(ctx context.Context, path string) (net.Conn, error) { return winpipe.Dial(ctx, path) }

// nebulaSocketPath is a control socket of Nebula for a test: a named pipe of its own on Windows (localapi).
func nebulaSocketPath(t interface{ Name() string }, _ string) string {
	return winpipe.Name(`C:\magrathea-test\` + t.Name())
}
