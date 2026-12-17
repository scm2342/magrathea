//go:build !windows && !magrathea_agent

package main

import "net"

// listenAgent listens on the agent socket at path (a fake agent of a test).
func listenAgent(path string) (net.Listener, error) { return net.Listen("unix", path) }
