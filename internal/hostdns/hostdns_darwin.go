//go:build darwin

package hostdns

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"

	"github.com/scm2342/magrathea/internal/zone"
)

// NewKeeper is the keeper of the host DNS of macOS: a file in /etc/resolver for the zone (plan 51 §2), only while the
// agent holds the stub port (S-181: each local user can bind a port above 1023).
// macOS has no exit node (plan 51): exitFallback is not used.
func NewKeeper(path string, log *slog.Logger, _ func() bool, _ string) interface{ Run(context.Context) } {
	return &DirKeeper{Path: path, Dir: ResolverDir, Log: log, Holders: lsofHolders("/usr/sbin/lsof")}
}

// Check reports whether macOS sends the names of the zone of f to the stub resolver (for the status; read only).
func Check(_ context.Context, f *zone.File) (bool, string) {
	return CheckDir(ResolverDir, f)
}

// lsofHolders runs lsof (macOS: /usr/sbin/lsof) for the users of the sockets on the port of addr. lsof exits with 1
// and no output when no socket matches.
func lsofHolders(lsof string) func(addr string, port int) ([]uint32, error) {
	return func(addr string, port int) ([]uint32, error) {
		out, err := exec.Command(lsof, lsofArgs(addr, port)...).Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 && len(out) == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return parseLsofUIDs(out), nil
	}
}

// statusFromFile: the status of the agent reads the file of the keeper (CheckStatus).
const statusFromFile = false
