package hostdns

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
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
	// StatusPath is the status file for the agent (StatusFile in the runtime directory, S-370); empty: none.
	StatusPath string
	zone       string // the zone that this keeper added
	now        func() time.Time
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
			// S-372: also a forward zone of this zone to the stub addresses that this keeper did not add (a
			// magrathea nebula that was killed left it).
			if k.zone == "" {
				if out, lerr := k.Control("list_forwards"); lerr == nil && unboundHas(out, f) {
					k.zone = f.Zone
				}
			}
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
	// Then the cache of the zone goes: it can have answers of before the zone (an NXDOMAIN of the upstream, up to
	// cache-max-negative-ttl).
	for _, args := range [][]string{{"local_zone", f.Zone, "transparent"},
		append([]string{"forward_add", "+i", f.Zone}, unboundTargets(f)...), {"flush_zone", f.Zone}} {
		if out, err := k.Control(args...); err != nil {
			return fmt.Errorf("unbound-control %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
		}
	}
	k.zone = f.Zone
	k.Log.Info("the overlay DNS: the zone is a forward zone of unbound", "zone", f.Zone, "to", unboundTargets(f))
	return nil
}

// step is Step, then the status file (S-370).
func (k *UnboundKeeper) step() error {
	err := k.Step()
	if k.StatusPath == "" {
		return err
	}
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	s := Status{Zone: k.zone, Resolved: err == nil && k.zone != "", Time: now().UTC()}
	switch {
	case err != nil:
		s.Detail = "the names of the zone do not resolve on this host: " + err.Error()
	case k.zone == "":
		s.Detail = "the overlay DNS is off"
	default:
		s.Detail = "unbound sends the names of " + k.zone + " to the stub resolver"
	}
	if b, merr := json.Marshal(s); merr == nil {
		if werr := writeAtomic(k.StatusPath, b, 0o640); werr != nil {
			k.Log.Warn("the overlay DNS: the status file", "error", werr)
		}
	}
	return err
}

// writeAtomic writes path as a new file and renames it into place.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// remove removes the forward zone that this keeper added.
func (k *UnboundKeeper) remove() error {
	if k.zone == "" {
		return nil
	}
	for _, args := range [][]string{{"forward_remove", "+i", k.zone}, {"local_zone_remove", k.zone},
		{"flush_zone", k.zone}} {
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
		if err := k.step(); err != nil {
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

// fstatPIDs returns the processes of the sockets on addr:port in the output of fstat -n (OpenBSD): UDP, and TCP that
// listens. The PID, not the user: fstat cuts the user names to 8 characters.
func fstatPIDs(out []byte, addr string, port int) []int {
	hp := net.JoinHostPort(addr, strconv.Itoa(port))
	var pids []int
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || (f[4] != "internet" && f[4] != "internet6") || strings.Contains(sc.Text(), "<--") ||
			strings.Contains(sc.Text(), "-->") {
			continue
		}
		if f[len(f)-1] == hp && (f[6] == "udp" || f[6] == "tcp") {
			if pid, err := strconv.Atoi(f[2]); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// sockstatPIDs returns the processes of the sockets on addr:port in the output of sockstat -q -w -l -P udp,tcp
// (FreeBSD).
func sockstatPIDs(out []byte, addr string, port int) []int {
	hp := net.JoinHostPort(addr, strconv.Itoa(port))
	var pids []int
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 6 && f[5] == hp && (strings.HasPrefix(f[4], "udp") || strings.HasPrefix(f[4], "tcp")) {
			if pid, err := strconv.Atoi(f[2]); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// pidUIDs are the UIDs of the processes pids in the output of ps -ax -o pid= -o uid=.
func pidUIDs(ps []byte, pids []int) ([]uint32, error) {
	uids := map[int]uint32{}
	sc := bufio.NewScanner(bytes.NewReader(ps))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		uid, err2 := strconv.ParseUint(f[1], 10, 32)
		if err1 == nil && err2 == nil {
			uids[pid] = uint32(uid)
		}
	}
	out := make([]uint32, 0, len(pids))
	for _, p := range pids {
		uid, ok := uids[p]
		if !ok {
			return nil, fmt.Errorf("the process %d of the socket: not in ps", p)
		}
		out = append(out, uid)
	}
	return out, nil
}
