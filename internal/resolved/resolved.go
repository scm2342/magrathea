// Package resolved sets the link DNS of systemd-resolved for the Nebula interface from dns.json (plans/21,
// question 86): the stub resolver of the agent for the routing domain ~<zone>. resolved permits this only for root
// or with a polkit rule (spike resolved): `magrathea nebula` runs as magrathea-nebula with the rule of
// contrib/polkit; in `magrathea up`, the root parent process does it.
package resolved

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// Runner runs resolvectl with the arguments (tests replace it).
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// Resolvectl runs the resolvectl of the system.
func Resolvectl(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("resolvectl %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Apply sets the link DNS of f.Dev: the stub resolver on the overlay addresses and the routing domain ~<zone>. In
// the mode off, it reverts the link.
func Apply(ctx context.Context, f *zone.File, run Runner) error {
	if f.Mode != zone.ModeSplit {
		return nil
	}
	if _, err := run(ctx, append([]string{"dns", f.Dev}, f.Addresses...)...); err != nil {
		return err
	}
	_, err := run(ctx, "domain", f.Dev, "~"+f.Zone)
	return err
}

// Revert removes the link DNS of the interface.
func Revert(ctx context.Context, dev string, run Runner) error {
	_, err := run(ctx, "revert", dev)
	return err
}

// Keeper keeps the link DNS equal to dns.json. A new interface (Nebula started again) loses the link DNS
// (spike resolved, R5); thus, the key of the last success contains the index of the interface.
type Keeper struct {
	Path     string // dns.json
	Exec     Runner // default Resolvectl
	Log      *slog.Logger
	Interval time.Duration                 // default 5 s
	Index    func(dev string) (int, error) // default: net.InterfaceByName
	last     string
	reverted string
}

// Step does one comparison and, if necessary, one change. It returns the error of resolvectl.
func (k *Keeper) Step(ctx context.Context) error {
	b, err := os.ReadFile(k.Path)
	if err != nil {
		return nil // no dns.json (a server node, or an older agent): Magrathea does not touch the DNS
	}
	f, err := zone.Parse(b)
	if err != nil {
		return err
	}
	if f.Mode != zone.ModeSplit {
		if f.Dev != "" && k.reverted != f.Dev {
			if err := Revert(ctx, f.Dev, k.Exec); err != nil {
				return err
			}
			k.reverted = f.Dev
		}
		k.last = ""
		return nil
	}
	idx, err := k.Index(f.Dev)
	if err != nil {
		return nil // Nebula did not make the interface yet; the next step tries again
	}
	// Only what resolved gets: a new record in the view does not change the link DNS.
	key := fmt.Sprintf("%d %s %s %s", idx, f.Dev, f.Zone, strings.Join(f.Addresses, " "))
	if key == k.last {
		return nil
	}
	if err := Apply(ctx, f, k.Exec); err != nil {
		return err
	}
	k.last, k.reverted = key, ""
	k.Log.Info("systemd-resolved: link DNS set", "dev", f.Dev, "zone", f.Zone, "servers", strings.Join(f.Addresses, " "))
	return nil
}

// Run calls Step until ctx ends. It logs each new error once.
func (k *Keeper) Run(ctx context.Context) {
	if k.Exec == nil {
		k.Exec = Resolvectl
	}
	if k.Interval == 0 {
		k.Interval = 5 * time.Second
	}
	if k.Index == nil {
		k.Index = func(dev string) (int, error) {
			i, err := net.InterfaceByName(dev)
			if err != nil {
				return 0, err
			}
			return i.Index, nil
		}
	}
	var lastErr string
	for {
		msg := ""
		if err := k.Step(ctx); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != lastErr {
			k.Log.Warn("systemd-resolved: link DNS not set (without root, the polkit rule of magrathea is necessary)",
				"error", msg)
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			return
		case <-time.After(k.Interval):
		}
	}
}

// Check reports whether resolved has the link DNS of f (for the status, plans/21): read only, no privilege.
func Check(ctx context.Context, f *zone.File, run Runner) (bool, string) {
	if f == nil || f.Mode != zone.ModeSplit {
		return false, "off"
	}
	out, err := run(ctx, "status", f.Dev)
	if err != nil {
		if strings.Contains(err.Error(), "executable file not found") {
			return false, "systemd-resolved is not installed (resolvectl not found)"
		}
		return false, err.Error()
	}
	s := string(out)
	switch {
	case !strings.Contains(s, f.Addresses[0]):
		return false, "systemd-resolved has not the stub resolver for " + f.Dev + " (see the log of magrathea nebula)"
	case !strings.Contains(s, "~"+f.Zone):
		return false, "systemd-resolved has not the domain ~" + f.Zone + " for " + f.Dev
	}
	return true, "systemd-resolved sends " + f.Zone + " to the stub resolver"
}
