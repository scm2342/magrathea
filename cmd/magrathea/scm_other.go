//go:build !windows

package main

// runService: only Windows has a service control manager that starts the binary as a service.
func runService([]string) (int, bool) { return 0, false }
