//go:build unix

package agent

import "syscall"

// terminate asks the process pid to stop (SIGTERM; Nebula then closes its tunnels and the device).
func terminate(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
