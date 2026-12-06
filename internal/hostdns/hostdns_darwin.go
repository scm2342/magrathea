//go:build darwin

package hostdns

import (
	"context"
	"log/slog"

	"github.com/scm2342/magrathea/internal/zone"
)

// NewKeeper is the keeper of the host DNS of macOS: a file in /etc/resolver for the zone (plan 51 §2).
func NewKeeper(path string, log *slog.Logger) interface{ Run(context.Context) } {
	return &DirKeeper{Path: path, Dir: ResolverDir, Log: log}
}

// Check reports whether macOS sends the names of the zone of f to the stub resolver (for the status; read only).
func Check(_ context.Context, f *zone.File) (bool, string) {
	return CheckDir(ResolverDir, f)
}
