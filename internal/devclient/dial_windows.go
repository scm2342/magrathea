package devclient

import (
	"context"
	"net"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// dialAgent connects to the pipe of the agent (ADR-0088) and checks that the agent owns it.
func dialAgent(ctx context.Context, path string) (net.Conn, error) { return winpipe.Dial(ctx, path) }
