//go:build windows && !magrathea_agent

package main

import "path/filepath"

// The paths of the server node and of the signer on Windows: only the full build has these commands, and nodeOnly
// stops them (Windows is not a server node).
var (
	defaultServerNebulaSocket = filepath.Join(winRunDir, "server-nebula.sock")
	defaultSignerDir          = filepath.Join(winBase, "signer")
	defaultSignerSocket       = filepath.Join(winRunDir, "signer.sock")
)
