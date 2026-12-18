//go:build linux && !android

package devfeature

// hostCapabilities: a Linux host runs the WireGuard bridges (the service magrathea-wgbridge).
var hostCapabilities = []string{WireGuardBridge}
