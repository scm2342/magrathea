//go:build linux && !android

package devfeature

import (
	"os"
	"path/filepath"

	"github.com/scm2342/magrathea/internal/syscmd"
)

// unitDirs are the directories of the systemd units (tests change them).
var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system", "/lib/systemd/system"}

// hostCapabilities: a Linux host runs the WireGuard bridges only with nft and the unit of its bridges (S-425): unit
// is magrathea-wgbridge.service for the agent and magrathea-server-wgbridge.service for a server node.
func hostCapabilities(unit string) []string {
	if bridgeHost(unit) {
		return []string{WireGuardBridge}
	}
	return nil
}

func bridgeHost(unit string) bool {
	p, err := syscmd.Path("nft")
	if err != nil {
		return false
	}
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	for _, d := range unitDirs {
		if _, err := os.Stat(filepath.Join(d, unit)); err == nil {
			return true
		}
	}
	return false
}
