//go:build !linux

package workloadrun

// Harden is only on Linux (plan 78 §1).
func Harden() error { return ErrNotLinux }

// CanSetID is only on Linux.
func CanSetID() bool { return false }
