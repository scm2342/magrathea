//go:build !magrathea_agent

package main

import (
	"net"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// listenAgent listens on the pipe of the agent for path (ADR-0088; a fake agent of a test).
func listenAgent(path string) (net.Listener, error) { return winpipe.Listen(path, "") }
