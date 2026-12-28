// Package runner runs the proxies of the services of a Linux device (plan 61 §8): the supervisor of the unit
// magrathea-services and the process of one service. The supervisor opens the key of each service and gives each
// process only its own key; the process closes its file access with Landlock before Nebula starts.
package runner

import (
	"crypto/ed25519"
	"errors"
	"log/slog"
	"time"

	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

// ErrRestart reports that the ports of the service changed: the process stops, and the supervisor starts it again.
var ErrRestart = errors.New("the ports of the service changed")

// ExitRestart is the exit code of `magrathea services run` after ErrRestart.
const ExitRestart = 3

// Input is one message of the supervisor to the process of a service (JSON on its standard input): the complete
// Nebula configuration of the identity (with the key inline), the lighthouses and the ports. The first message starts
// the proxy; each later one is a reload.
type Input struct {
	YAML        string            `json:"yaml"`
	Lighthouses []string          `json:"lighthouses"`
	Ports       []devservice.Port `json:"ports"`
	// Identity is the table of the callers of this service (plan 64 §6: only its own rows); it comes with the
	// firewall in one input, and a new table does not end the process.
	Identity *callertable.IdentityTable `json:"identity,omitempty"`
	// Signed is the signed identity for the ports with a signed backend (plan 71 §4; nil: the identity is off).
	Signed *Signed `json:"signed,omitempty"`
}

// Signed is what a process needs for the signed header: the field service and, with a valid statement, the signing key
// of its own identity. Without a statement, the header has only the addresses (a verifier refuses it).
type Signed struct {
	Service   string `json:"service"`
	Statement []byte `json:"statement,omitempty"`
	Key       []byte `json:"key,omitempty"` // Ed25519: the seed
	EndMs     int64  `json:"end_ms,omitempty"`
}

// writer returns the writer of the signed header at now (nil: none).
func (s *Signed) writer(now time.Time) *signed.Writer {
	if s == nil || len(s.Statement) == 0 || len(s.Key) != ed25519.SeedSize || now.UnixMilli() >= s.EndMs {
		return nil
	}
	return &signed.Writer{Statement: s.Statement, Key: ed25519.NewKeyFromSeed(s.Key)}
}

// ReadDirs are the paths that a process of a service can read after Landlock: the name resolution, the time zone and
// the program files (S-450: the documentation names each one).
var ReadDirs = []string{"/etc", "/run/systemd/resolve", "/usr/share/zoneinfo", "/nix/store"}

// Options are the inputs of Run.
type Options struct {
	Build string
	Log   *slog.Logger
	// WithoutLandlock: the process also runs on a kernel without Landlock (a choice of the admin; the default is to
	// refuse, ADR-0002).
	WithoutLandlock bool
}

// SuperviseOptions are the inputs of Supervise.
type SuperviseOptions struct {
	DataDir   string // the folder of the agent: its file disconnected
	ConfigDir string // the current generation: <dir>/current
	KeysDir   string // <dir>/services
	StatusDir string // the runtime directory of the unit: the state of each proxy for the agent ("": none; S-430)
	WrapKey   []byte // the wrapping key services-key (nil: plain key files)
	Exe       string // the magrathea binary
	// RunArgs are more arguments of `magrathea services run` (for example -without-landlock).
	RunArgs []string
	Log     *slog.Logger
	Poll    time.Duration // 0: 2 s
	// UnixCheck checks the directories of a unix socket backend before each connect (nil:
	// devservice.CheckUnixDirs; tests set it).
	UnixCheck func(path string, owner uint32) error
}

func (o SuperviseOptions) unixCheck() func(path string, owner uint32) error {
	if o.UnixCheck != nil {
		return o.UnixCheck
	}
	return devservice.CheckUnixDirs
}
