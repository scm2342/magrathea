package hostdns

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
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
	// Holders returns the users of the sockets on the port of an address (UDP, and TCP that listens); nil: no check.
	// S-181: on macOS the stub port is not a port of root; the file goes to the zone only when the agent (the owner
	// of dns.json) holds the port on each overlay address.
	Holders func(addr string, port int) ([]uint32, error)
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
	if f.Active() && k.Holders != nil {
		if err := agentHolds(k.Path, f, k.Holders); err != nil {
			changed, serr := Sync(k.Dir, &zone.File{Mode: zone.ModeOff})
			if serr != nil {
				return changed, serr
			}
			return changed, err
		}
	}
	return Sync(k.Dir, f)
}

// agentHolds reports an error when the stub port of an overlay address of f has no socket, or a socket of a user
// that is not the owner of dns.json at path (the agent).
func agentHolds(path string, f *zone.File, holders func(addr string, port int) ([]uint32, error)) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	agent, ok := fileOwner(fi)
	if !ok {
		return fmt.Errorf("the owner of %s is not known", path)
	}
	for _, a := range f.Addresses {
		uids, err := holders(a, zone.StubPort)
		if err != nil {
			return fmt.Errorf("the users of the port %d on %s: %w", zone.StubPort, a, err)
		}
		if len(uids) == 0 {
			return fmt.Errorf("the stub resolver does not listen on %s port %d yet", a, zone.StubPort)
		}
		if i := slices.IndexFunc(uids, func(u uint32) bool { return u != agent }); i >= 0 {
			return fmt.Errorf("another user (UID %d) holds the port %d on %s, not the agent: the names of the zone "+
				"do not go to it", uids[i], zone.StubPort, a)
		}
	}
	return nil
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
