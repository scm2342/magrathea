//go:build !darwin && !openbsd && !freebsd && !windows

package hostdns

import (
	"context"
	"log/slog"

	"github.com/scm2342/magrathea/internal/resolved"
	"github.com/scm2342/magrathea/internal/zone"
)

// NewKeeper is the keeper of the host DNS of Linux: the link DNS of systemd-resolved (plans/21). exitFallback reports
// whether the full tunnel of the exit node fell back: then the DNS of the exit node falls back too.
func NewKeeper(path string, log *slog.Logger, exitFallback func() bool, _ string) interface{ Run(context.Context) } {
	return &resolved.Keeper{Path: path, Log: log, ExitFallback: exitFallback}
}

// Check reports whether systemd-resolved has the link DNS of f (for the status; read only).
func Check(ctx context.Context, f *zone.File) (bool, string) {
	return resolved.Check(ctx, f, resolved.Resolvectl)
}

// statusFromFile: the status of the agent reads the file of the keeper (CheckStatus).
const statusFromFile = false
