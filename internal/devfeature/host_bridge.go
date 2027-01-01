//go:build linux && !android

package devfeature

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"

	"github.com/scm2342/magrathea/internal/syscmd"
	"golang.org/x/sys/unix"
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

// servicesUnit runs the proxies of the services of a device (plan 61 §8).
const servicesUnit = "magrathea-services.service"

// serviceCapabilities: a Linux device runs the proxies of its services only with the unit magrathea-services (plan 61
// §8): the Nebula of each proxy runs in user space, without nft. Each proxy refuses to run without Landlock, so the
// capability also needs Landlock, or the choice of the admin -without-landlock in the unit (S-451, SR-2026-12-19).
func serviceCapabilities() []string {
	if unitExists(servicesUnit) && (landlockABI() >= 1 || unitHas(servicesUnit, []byte("-without-landlock"))) {
		// Plan 77 §4.3: the proxies of this binary take the identity of a caller without a row from the certificate.
		if UnixBackends() {
			return []string{ServiceProxy, ServiceIdentity, ServiceIdentityCert, ServiceIdentityTCP}
		}
		return []string{ServiceProxy, ServiceIdentityCert, ServiceIdentityTCP} // plan 71 §5: no unix socket is necessary
	}
	return nil
}

// UnixBackends reports whether the services of this host can have a backend on a unix socket (plan 64 §4): only
// where the seccomp filter of the proxies sees the family of each new socket (no socketcall; the architectures of
// runner.SeccompSupported).
func UnixBackends() bool {
	switch runtime.GOARCH {
	case "amd64", "arm64", "riscv64":
		return true
	}
	return false
}

// landlockABI is the Landlock ABI of the kernel (0: none; tests change it).
var landlockABI = func() int {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

// unitHas reports whether the unit file or one of its drop-ins has the text.
func unitHas(unit string, text []byte) bool {
	for _, d := range unitDirs {
		files, _ := filepath.Glob(filepath.Join(d, unit+".d", "*.conf"))
		for _, f := range append([]string{filepath.Join(d, unit)}, files...) {
			if b, err := os.ReadFile(f); err == nil && bytes.Contains(b, text) {
				return true
			}
		}
	}
	return false
}

// unitExists reports whether a directory of the systemd units has the unit.
func unitExists(unit string) bool {
	for _, d := range unitDirs {
		if _, err := os.Stat(filepath.Join(d, unit)); err == nil {
			return true
		}
	}
	return false
}

func bridgeHost(unit string) bool {
	p, err := syscmd.Path("nft")
	if err != nil {
		return false
	}
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	return unitExists(unit)
}
