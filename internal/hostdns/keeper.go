package hostdns

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// DirKeeper keeps the folder Dir in agreement with dns.json at Path (macOS: /etc/resolver), in `magrathea nebula` as
// root. When it stops (Nebula stops), it removes its files: the overlay addresses do not answer then.
type DirKeeper struct {
	Path     string
	Dir      string
	Log      *slog.Logger
	Interval time.Duration // default 5 s
}

// Step does one comparison and, if necessary, one change.
func (k *DirKeeper) Step() (bool, error) {
	b, err := os.ReadFile(k.Path)
	if err != nil {
		return false, nil // no dns.json (a server node, or an older agent): Magrathea does not touch the DNS
	}
	f, err := zone.Parse(b)
	if err != nil {
		return false, err
	}
	return Sync(k.Dir, f)
}

// Run calls Step until ctx ends, then removes the files of Magrathea. It logs each new error once.
func (k *DirKeeper) Run(ctx context.Context) {
	interval := k.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	var lastErr string
	for {
		msg := ""
		changed, err := k.Step()
		if err != nil {
			msg = err.Error()
		} else if changed {
			k.Log.Info("the overlay DNS: the resolver files changed", "dir", k.Dir)
		}
		if msg != "" && msg != lastErr {
			k.Log.Warn("the overlay DNS: the resolver file is not set; names of the zone do not resolve (the overlay "+
				"addresses work)", "error", msg)
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			if err := Clear(k.Dir); err != nil {
				k.Log.Warn("the overlay DNS: the resolver files stay", "dir", k.Dir, "error", err)
			}
			return
		case <-time.After(interval):
		}
	}
}
