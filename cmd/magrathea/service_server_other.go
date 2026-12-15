//go:build linux || darwin

package main

import "fmt"

// serverService: a server node without systemd is for OpenBSD and FreeBSD (plan 57 §4.2); Linux has the systemd units
// (magrathea install -server), macOS has no server node.
func serverService(x cmdIO, _, _ string, _ bool) int {
	fmt.Fprintln(x.stderr, "magrathea service: -server is for OpenBSD and FreeBSD (Linux: magrathea install -server "+
		"installs the systemd units)")
	return 2
}
