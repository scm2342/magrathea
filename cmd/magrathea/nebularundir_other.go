//go:build !windows

package main

import "path/filepath"

// nebulaRunDir is the runtime folder of magrathea nebula: the folder of its control socket.
func nebulaRunDir(socket string) string { return filepath.Dir(socket) }
