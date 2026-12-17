//go:build !windows

package agent

// platformProtector: none outside Windows (systemd credentials, the supervisor of macOS, or plain files).
var platformProtector blobProtector
