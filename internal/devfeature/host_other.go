//go:build !linux || android

package devfeature

// hostCapabilities: no capabilities of the host on this platform.
var hostCapabilities []string
