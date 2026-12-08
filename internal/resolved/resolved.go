// Package resolved sets the link DNS of systemd-resolved for the Nebula interface from dns.json (plans/21,
// question 86): the stub resolver of the agent for the routing domain ~<zone>. resolved permits this only for root
// or with a polkit rule (spike resolved): `magrathea nebula` runs as magrathea-nebula with the rule of
// contrib/polkit; in `magrathea up`, the root parent process does it.
package resolved

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/syscmd"
	"github.com/scm2342/magrathea/internal/zone"
)

// Runner runs resolvectl with the arguments (tests replace it).
type Runner func(ctx context.Context, args ...string) ([]byte, error)

// Resolvectl runs the resolvectl of the system (internal/syscmd: not from PATH).
func Resolvectl(ctx context.Context, args ...string) ([]byte, error) {
	cmd, err := syscmd.Command(ctx, "resolvectl", args...)
	if err != nil {
		return nil, err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("resolvectl %s: %w: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Apply sets the link DNS of f.Dev: the stub resolver on the overlay addresses and the routing domain ~<zone>. In
// the mode off, it reverts the link.
func Apply(ctx context.Context, f *zone.File, run Runner) error {
	if !f.Active() {
		return nil
	}
	if _, err := run(ctx, append([]string{"dns", f.Dev}, f.Addresses...)...); err != nil {
		return err
	}
	_, err := run(ctx, append([]string{"domain", f.Dev}, Domains(f)...)...)
	return err
}

// Domains returns the domains of the link: the routing domain of the zone, "~." in the mode full (all names to the
// stub resolver; plans/24), and the search domains.
func Domains(f *zone.File) []string {
	out := []string{"~" + f.Zone}
	if f.Mode == zone.ModeFull {
		out = append(out, "~.")
	}
	return append(out, f.Search...)
}

// Revert removes the link DNS of the interface.
func Revert(ctx context.Context, dev string, run Runner) error {
	_, err := run(ctx, "revert", dev)
	return err
}

// Keeper keeps the link DNS equal to dns.json. A new interface (Nebula started again) loses the link DNS (spike
// resolved, R5), and another program can change it (for example dhcpcd through resolvconf, VM test dns); thus,
// each step reads the state of resolved (read only) and sets the link DNS again when it is not there.
type Keeper struct {
	Path string // dns.json
	// Read reads dns.json (default os.ReadFile of Path). `magrathea up` (root) reads it only below the state
	// directory of the user (F25 of the security review).
	Read     func() ([]byte, error)
	Exec     Runner // default Resolvectl
	Log      *slog.Logger
	Interval time.Duration                 // default 5 s
	Index    func(dev string) (int, error) // default: net.InterfaceByName
	// ExitFallback reports whether the full tunnel of the exit node fell back (gateway.Keeper.FallBack); nil: never.
	// Then the mode full of the exit node (zone.File.ExitFull) becomes the mode split.
	ExitFallback func() bool
	fellBack     bool
	last         string
	reverted     string
}

// Step does one comparison and, if necessary, one change. It returns the error of resolvectl.
func (k *Keeper) Step(ctx context.Context) error {
	read := k.Read
	if read == nil {
		read = func() ([]byte, error) { return os.ReadFile(k.Path) }
	}
	b, err := read()
	if err != nil {
		return nil // no dns.json (a server node, or an older agent): Magrathea does not touch the DNS
	}
	f, err := zone.Parse(b)
	if err != nil {
		return err
	}
	fellBack := f.ExitFull && f.Mode == zone.ModeFull && k.ExitFallback != nil && k.ExitFallback()
	if fellBack != k.fellBack {
		if fellBack {
			k.Log.Warn("exit node not reachable: the names outside the zone go to the resolver of the local network "+
				"until it is reachable again (no kill switch)", "dev", f.Dev)
		} else if f.Active() {
			k.Log.Info("exit node reachable again: all names go to dns.servers (exit.dns)", "dev", f.Dev)
		}
		k.fellBack = fellBack
	}
	if fellBack {
		f.Mode = zone.ModeSplit
	}
	if !f.Active() {
		if f.Dev != "" && k.reverted != f.Dev {
			if err := Revert(ctx, f.Dev, k.Exec); err != nil {
				return err
			}
			k.reverted = f.Dev
		}
		k.last = ""
		return nil
	}
	if _, err := k.Index(f.Dev); err != nil {
		return nil // Nebula did not make the interface yet; the next step tries again
	}
	if ok, _ := checkLink(ctx, f, k.Exec); ok {
		return nil
	}
	if err := Apply(ctx, f, k.Exec); err != nil {
		return err
	}
	// Only what resolved gets (not the records): the log says when this changes, or when it was lost.
	key := fmt.Sprintf("%s %s %s %s", f.Dev, strings.Join(Domains(f), " "), strings.Join(f.Addresses, " "), f.Mode)
	if key == k.last {
		k.Log.Warn("systemd-resolved: the link DNS was gone (a new interface, or another program changed it); set again",
			"dev", f.Dev)
	} else {
		k.Log.Info("systemd-resolved: link DNS set", "dev", f.Dev, "zone", f.Zone, "servers", strings.Join(f.Addresses, " "))
	}
	k.last, k.reverted = key, ""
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
			if err := errors.New(msg); NotRunning(err) {
				k.Log.Warn("systemd-resolved is not installed or does not run on this host: the overlay DNS is off; names of the zone do " +
					"not resolve (the overlay addresses work)")
			} else {
				k.Log.Warn("systemd-resolved: link DNS not set (without root, the polkit rule of magrathea is necessary)",
					"error", msg)
			}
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
	ok, why := checkLink(ctx, f, run)
	if ok || !f.ExitFull || f.Mode != zone.ModeFull {
		return ok, why
	}
	// The mode full of the exit node without ~.: the full tunnel fell back (magrathea nebula).
	split := *f
	split.Mode = zone.ModeSplit
	if ok, _ := checkLink(ctx, &split, run); ok {
		return true, "the exit node is not reachable: systemd-resolved sends " + f.Zone + " to the stub resolver, the " +
			"other names go to the resolver of the local network until it is reachable again"
	}
	return ok, why
}

// checkLink reports whether resolved has exactly the link DNS of f (the keeper uses it).
func checkLink(ctx context.Context, f *zone.File, run Runner) (bool, string) {
	if !f.Active() {
		return false, "off"
	}
	out, err := run(ctx, "status", f.Dev)
	if err != nil {
		if NotRunning(err) {
			return false, notRunning
		}
		return false, err.Error()
	}
	servers, domains := field(string(out), "DNS Servers"), field(string(out), "DNS Domain")
	for _, a := range f.Addresses {
		if !slices.Contains(servers, a) {
			return false, "systemd-resolved has not the stub resolver " + a + " for " + f.Dev + " (see the log of magrathea nebula)"
		}
	}
	for _, d := range Domains(f) {
		if !slices.Contains(domains, d) {
			return false, "systemd-resolved has not the domain " + d + " for " + f.Dev
		}
	}
	if f.Mode != zone.ModeFull && slices.Contains(domains, "~.") {
		return false, "systemd-resolved sends all names to the stub resolver, but the mode is " + f.Mode
	}
	if f.Mode == zone.ModeFull {
		return true, "systemd-resolved sends all names to the stub resolver (the mode full)"
	}
	return true, "systemd-resolved sends " + f.Zone + " to the stub resolver"
}

const notRunning = "systemd-resolved is not installed or does not run on this host: the overlay DNS needs it (plans/21)"

// NotRunning reports whether resolvectl failed because systemd-resolved is not installed or does not run (and not,
// for example, because of a missing permission).
func NotRunning(err error) bool {
	if err == nil {
		return false
	}
	for _, s := range []string{"executable file not found", "Could not activate remote peer", "unknown unit",
		"Failed to connect to service", "org.freedesktop.resolve1 was not provided"} {
		if strings.Contains(err.Error(), s) {
			return true
		}
	}
	return false
}

// field returns the values of a field of `resolvectl status <dev>`: the words after "<name>:", and the words of
// the next lines without a label (resolvectl continues a long list on such lines).
func field(out, name string) []string {
	var vals []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		label, rest, labeled := strings.Cut(t, ": ")
		if !labeled && strings.HasSuffix(t, ":") {
			label, rest, labeled = strings.TrimSuffix(t, ":"), "", true
		}
		if labeled { // a new field ends the last one (an IPv6 address has no ": ")
			in = label == name
			t = rest
		}
		if in {
			vals = append(vals, strings.Fields(t)...)
		}
	}
	return vals
}
