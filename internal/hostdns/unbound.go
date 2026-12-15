package hostdns

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// UnboundKeeper keeps the zone of dns.json at Path as a forward zone of the running unbound (OpenBSD and FreeBSD,
// question 482, plan 57 step f): unbound-control forward_add +i <zone> <address>@<stub port> while the agent holds the
// stub port on each overlay address (S-181), forward_remove when the DNS is off and when Nebula stops. It changes no
// file: after a restart of unbound, the next step adds the zone again. +i: the zone has no DNSSEC. A transparent local
// zone of the same name: a built-in local zone of unbound (test., home.arpa. and others) does not hide it.
type UnboundKeeper struct {
	Path     string
	Log      *slog.Logger
	Interval time.Duration // default 5 s
	// Control runs unbound-control with args and returns its output.
	Control func(args ...string) (string, error)
	// Holders returns the users of the sockets on the port of an address (UDP, and TCP that listens); nil: no check.
	Holders func(addr string, port int) ([]uint32, error)
	zone    string // the zone that this keeper added
}

// unboundTargets are the forward targets of f: each overlay address with the stub port.
func unboundTargets(f *zone.File) []string {
	out := make([]string, len(f.Addresses))
	for i, a := range f.Addresses {
		out[i] = a + "@" + strconv.Itoa(zone.StubPort)
	}
	return out
}

// Step does one comparison and, if necessary, one change.
func (k *UnboundKeeper) Step() error {
	f := &zone.File{Mode: zone.ModeOff}
	if b, err := os.ReadFile(k.Path); err == nil {
		if f, err = zone.Parse(b); err != nil {
			return err
		}
	}
	if !f.Active() {
		return k.remove()
	}
	if !zone.ValidName(f.Zone) {
		return fmt.Errorf("hostdns: zone %q", f.Zone)
	}
	if k.Holders != nil {
		if err := agentHolds(k.Path, f, k.Holders); err != nil {
			if rerr := k.remove(); rerr != nil {
				return rerr
			}
			return err
		}
	}
	if k.zone != "" && k.zone != f.Zone {
		if err := k.remove(); err != nil {
			return err
		}
	}
	out, err := k.Control("list_forwards")
	if err != nil {
		return fmt.Errorf("unbound does not answer (unbound-control list_forwards: %v: %s); the names of the zone do "+
			"not resolve on this host", err, strings.TrimSpace(out))
	}
	if unboundHas(out, f) {
		locals, err := k.Control("list_local_zones")
		if err == nil && localTransparent(locals, f.Zone) {
			k.zone = f.Zone
			return nil
		}
	}
	// A transparent local zone first: else a built-in local zone of unbound above the zone (for example test. or
	// home.arpa.) answers NXDOMAIN, and the forward zone is not asked.
	for _, args := range [][]string{{"local_zone", f.Zone, "transparent"},
		append([]string{"forward_add", "+i", f.Zone}, unboundTargets(f)...)} {
		if out, err := k.Control(args...); err != nil {
			return fmt.Errorf("unbound-control %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
		}
	}
	k.zone = f.Zone
	k.Log.Info("the overlay DNS: the zone is a forward zone of unbound", "zone", f.Zone, "to", unboundTargets(f))
	return nil
}

// remove removes the forward zone that this keeper added.
func (k *UnboundKeeper) remove() error {
	if k.zone == "" {
		return nil
	}
	for _, args := range [][]string{{"forward_remove", "+i", k.zone}, {"local_zone_remove", k.zone}} {
		if out, err := k.Control(args...); err != nil {
			return fmt.Errorf("unbound-control %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
		}
	}
	k.Log.Info("the overlay DNS: the forward zone of unbound removed", "zone", k.zone)
	k.zone = ""
	return nil
}

// Run calls Step until ctx ends, then removes the zone. It logs each new error once.
func (k *UnboundKeeper) Run(ctx context.Context) {
	interval := k.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	var lastErr string
	for {
		msg := ""
		if err := k.Step(); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != lastErr {
			k.Log.Warn("the overlay DNS: unbound has no forward zone; names of the zone do not resolve on this host "+
				"(the overlay addresses work)", "error", msg)
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			if err := k.remove(); err != nil {
				k.Log.Warn("the overlay DNS: the forward zone of unbound stays", "error", err)
			}
			return
		case <-time.After(interval):
		}
	}
}

// unboundHas reports whether the output of unbound-control list_forwards has the zone of f with its addresses (unbound
// shows them without the port) and the flag +i.
func unboundHas(out string, f *zone.File) bool {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || !strings.EqualFold(strings.TrimSuffix(fields[0], "."), f.Zone) || fields[2] != "forward" {
			continue
		}
		rest := fields[3:]
		if len(rest) == 0 || rest[0] != "+i" {
			return false
		}
		got := slices.Clone(rest[1:])
		want := slices.Clone(f.Addresses)
		slices.Sort(got)
		slices.Sort(want)
		return slices.Equal(got, want)
	}
	return false
}

// localTransparent reports whether the output of unbound-control list_local_zones has the zone as a transparent zone.
func localTransparent(out, z string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(strings.TrimSuffix(f[0], "."), z) && f[1] == "transparent" {
			return true
		}
	}
	return false
}

// CheckUnbound reports whether unbound sends the names of the zone of f to the stub resolver (for the status).
func CheckUnbound(control func(args ...string) (string, error), f *zone.File) (bool, string) {
	out, err := control("list_forwards")
	if err != nil {
		return false, "unbound does not answer: the names of the zone do not resolve on this host"
	}
	if !unboundHas(out, f) {
		return false, "unbound has no forward zone " + f.Zone + " to the stub resolver"
	}
	return true, "unbound sends the names of " + f.Zone + " to the stub resolver"
}

// fstatUsers returns the users of the sockets on addr:port in the output of fstat -n (OpenBSD): UDP, and TCP that
// listens (a connected socket has an arrow).
func fstatUsers(out []byte, addr string, port int) []string {
	hp := net.JoinHostPort(addr, strconv.Itoa(port))
	var users []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || (f[4] != "internet" && f[4] != "internet6") || strings.Contains(sc.Text(), "<--") ||
			strings.Contains(sc.Text(), "-->") {
			continue
		}
		if f[len(f)-1] == hp && (f[6] == "udp" || f[6] == "tcp") {
			users = append(users, f[0])
		}
	}
	return users
}

// sockstatUsers returns the users of the sockets on addr:port in the output of sockstat -q -l -P udp,tcp (FreeBSD).
func sockstatUsers(out []byte, addr string, port int) []string {
	hp := net.JoinHostPort(addr, strconv.Itoa(port))
	var users []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 6 && f[5] == hp && (strings.HasPrefix(f[4], "udp") || strings.HasPrefix(f[4], "tcp")) {
			users = append(users, f[0])
		}
	}
	return users
}

// userIDs are the UIDs of the users names.
func userIDs(names []string) ([]uint32, error) {
	out := make([]uint32, 0, len(names))
	for _, n := range names {
		u, err := user.Lookup(n)
		if err != nil {
			return nil, err
		}
		id, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(id))
	}
	return out, nil
}
