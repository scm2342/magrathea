//go:build !openbsd

package agent

// Sandbox: only OpenBSD has unveil and pledge (plan 57 step g); nothing on the other systems.
func Sandbox(Options, bool) error { return nil }
