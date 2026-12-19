//go:build !linux || android

package devfeature

// hostCapabilities: no capabilities of the host on this platform.
func hostCapabilities(string) []string { return nil }

// serviceCapabilities: no proxies of services on this platform.
func serviceCapabilities() []string { return nil }
