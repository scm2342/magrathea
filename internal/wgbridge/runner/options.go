// Package runner runs the WireGuard bridges of a Linux host (plan 58 §9): the supervisor of the unit
// magrathea-wgbridge and the process of one bridge in its own network namespace. The checks and the rules are in the
// package wgbridge (the agent uses them without this package).
package runner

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

// SuperviseOptions are the directories of the bridges of a host.
type SuperviseOptions struct {
	DataDir   string // the folder of the agent: <dir> (its file disconnected)
	ConfigDir string // the current generation: <dir>/current
	KeysDir   string // <dir>/keys
	StatusDir string // the runtime directory of the unit ("": no status files)
	ModeFile  string // the status file of magrathea nebula (its firewall mode)
	Exe       string // the magrathea binary
	Log       *slog.Logger
	Poll      time.Duration // 0: 2 s
}
