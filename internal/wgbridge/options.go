package wgbridge

import (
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
