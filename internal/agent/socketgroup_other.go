//go:build !linux && !darwin && !openbsd && !freebsd && !windows

package agent

// groupIs: the group of a file is not known here; the agent changes it.
func groupIs(string, int) bool { return false }
