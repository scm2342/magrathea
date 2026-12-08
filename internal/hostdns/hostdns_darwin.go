//go:build darwin

package hostdns

import (
	"context"
	"log/slog"

	"github.com/scm2342/magrathea/internal/zone"
)

// NewKeeper is the keeper of the host DNS of macOS: a file in /etc/resolver for the zone (plan 51 §2), only while the
// agent holds the stub port (S-181: each local user can bind a port above 1023).
func NewKeeper(path string, log *slog.Logger) interface{ Run(context.Context) } {
	return &DirKeeper{Path: path, Dir: ResolverDir, Log: log, Holders: lsofHolders("/usr/sbin/lsof")}
}

// Check reports whether macOS sends the names of the zone of f to the stub resolver (for the status; read only).
func Check(_ context.Context, f *zone.File) (bool, string) {
	return CheckDir(ResolverDir, f)
}
