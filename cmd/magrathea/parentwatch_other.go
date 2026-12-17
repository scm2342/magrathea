//go:build !openbsd && !windows

package main

// startParentWatch: the other systems end the children with the service (the parent-death signal of Linux and FreeBSD,
// launchd on macOS); takeServiceParent removes the variable.
func startParentWatch() { _, _ = takeServiceParent() }
