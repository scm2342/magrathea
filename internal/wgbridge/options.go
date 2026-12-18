package wgbridge

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
)

// Layout of the files of the bridges on a host (plan 58 §9): flat files in the generation of the host (they change
// together with its Nebula configuration) and in its key directory.
//
//	<dir>/current/<bridge ID>.pb    the WireGuardBridgeConfig of the bundle
//	<dir>/current/<bridge ID>.yml   the complete Nebula configuration of the identity
//	<dir>/current/<bridge ID>.crt   the certificate of the identity
//	<dir>/keys/<bridge ID>.wireguard.key[.enc], <bridge ID>.nebula.key[.enc]   the keys of the bridge (made by the host)
const (
	BridgeExt = ".pb"
	NebulaExt = ".yml"
	CertExt   = ".crt"
	WGKeyExt  = ".wireguard.key"
	NebKeyExt = ".nebula.key"
	IDPrefix  = "wgb_"
	SealedExt = ".enc"
)

// DisconnectedFile is the file of a disconnect by the user in the folder of the agent (ADR-0066; the agent writes it).
const DisconnectedFile = "disconnected"

// RunAllows reports whether the bridges of the host run, with the reason when not: not while the user disconnected
// the device (ADR-0066: the switch stops all the overlay traffic of the host), and only in the firewall mode managed
// (ModeAllows). dataDir is the folder of the agent ("": a server node).
func RunAllows(dataDir, statusPath string, now time.Time) (bool, string) {
	if dataDir == "" { // a server node: no switch of a user
		return ModeAllows(statusPath, now)
	}
	if _, err := os.Lstat(filepath.Join(dataDir, DisconnectedFile)); err == nil {
		return false, "the device is disconnected"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, "the switch of the device: " + err.Error() // fail closed
	}
	return ModeAllows(statusPath, now)
}

// ModeAllows reports whether the firewall mode of the host permits its bridges, with the reason when not: only the
// mode managed (ADR-0090, plan 54). The mode is in the status file of magrathea nebula; without a current status,
// the bridges wait.
func ModeAllows(statusPath string, now time.Time) (bool, string) {
	s, current, err := gateway.ReadStatus(statusPath, now)
	switch {
	case err != nil:
		return false, "no status of magrathea nebula (" + err.Error() + ")"
	case !current:
		return false, "the status of magrathea nebula is old"
	case s.Mode != "" && s.Mode != gateway.ModeManaged:
		return false, "the firewall mode of the host is " + s.Mode + "; a WireGuard bridge needs the mode managed"
	}
	return true, ""
}
