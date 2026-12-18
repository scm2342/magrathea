package wgbridge

import (
	"errors"
	"log/slog"
	"time"
)

// ErrRestart reports that the configuration of the bridge changed in more than its peers: the process stops, and
// the supervisor starts it again with the new configuration.
var ErrRestart = errors.New("the configuration of the bridge changed")

// ExitRestart is the exit code of `magrathea wgbridge run` after ErrRestart.
const ExitRestart = 3

// Options are the files of one bridge.
type Options struct {
	Bridge       string // bridge.pb: the WireGuardBridgeConfig of the bundle
	Nebula       string // nebula.yml: the complete configuration of the identity
	WireGuardKey string // the private WireGuard key (base64; .enc: encrypted with nebula-key)
	Status       string // the status file for the agent ("": none)
	Build        string
	Log          *slog.Logger
	// Poll is the interval of the check of the bridge file (0: 5 s).
	Poll time.Duration
}

// Layout of the files of the bridges on a host (plan 58 §9):
//
//	<config>/<bridge ID>/bridge.pb      the WireGuardBridgeConfig of the bundle
//	<config>/<bridge ID>/nebula.yml     the complete Nebula configuration of the identity
//	<keys>/<bridge ID>/wireguard.key[.enc], nebula.key[.enc]   the keys of the bridge (made by the host)
const (
	BridgeFile = "bridge.pb"
	NebulaFile = "nebula.yml"
	WGKeyFile  = "wireguard.key"
	NebKeyFile = "nebula.key"
)

// SuperviseOptions are the directories of the bridges of a host.
type SuperviseOptions struct {
	ConfigDir string // the current generation: <dir>/current/wireguard
	KeysDir   string // <dir>/keys/wireguard
	StatusDir string // the runtime directory of the unit ("": no status files)
	Exe       string // the magrathea binary
	Log       *slog.Logger
	Poll      time.Duration // 0: 2 s
}
