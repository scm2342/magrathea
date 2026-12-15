//go:build openbsd || freebsd

package hostdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/syscmd"
	"github.com/scm2342/magrathea/internal/zone"
)

// NewKeeper is the keeper of the host DNS of OpenBSD and FreeBSD (question 482): the zone as a forward zone of the
// running unbound, only while the agent holds the stub port (S-181). These systems have no exit node in use (question
// 405): exitFallback is not used.
func NewKeeper(path string, log *slog.Logger, _ func() bool, statusPath string) interface{ Run(context.Context) } {
	k := &UnboundKeeper{Path: path, Log: log, Holders: bsdHolders, StatusPath: statusPath}
	k.Control = func(args ...string) (string, error) {
		name, err := unboundControl()
		if err != nil {
			return "", err
		}
		return run(name, args...)
	}
	return k
}

// Check reports whether unbound sends the names of the zone of f to the stub resolver (for the status; read only).
// The mode full is not available: the other names use the DNS of the system.
func Check(_ context.Context, f *zone.File) (bool, string) {
	name, err := unboundControl()
	if err != nil {
		return false, "no unbound-control: the names of the zone do not resolve on this host"
	}
	ok, msg := CheckUnbound(func(args ...string) (string, error) { return run(name, args...) }, f)
	if ok && f.Mode == zone.ModeFull {
		msg += "; the other names use the DNS of the system (no mode full on this system)"
	}
	return ok, msg
}

// unboundControl is the control program of the unbound of the base system: local-unbound-control (FreeBSD) or
// unbound-control (OpenBSD; also FreeBSD with the package, MAGRATHEA_UNBOUND_CONTROL).
func unboundControl() (string, error) {
	for _, n := range []string{"local-unbound-control", "unbound-control"} {
		if _, err := syscmd.Path(n); err == nil {
			return n, nil
		}
	}
	return "", errors.New("no unbound-control and no local-unbound-control")
}

// run runs a program of the system (internal/syscmd) and returns its output.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, err := syscmd.Command(ctx, name, args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// bsdHolders returns the UIDs of the processes of the sockets on the port of addr (UDP, and TCP that listens): fstat -n
// on OpenBSD, sockstat on FreeBSD, then ps for the UIDs (fstat cuts the user names).
func bsdHolders(addr string, port int) ([]uint32, error) {
	var pids []int
	if runtime.GOOS == "freebsd" {
		// -w: else sockstat cuts the column of a long IPv6 address.
		out, err := run("sockstat", "-q", "-w", "-l", "-P", "udp,tcp", "-p", strconv.Itoa(port))
		if err != nil {
			return nil, fmt.Errorf("sockstat: %w: %s", err, strings.TrimSpace(out))
		}
		pids = sockstatPIDs([]byte(out), addr, port)
	} else {
		out, err := run("fstat", "-n")
		if err != nil {
			return nil, fmt.Errorf("fstat: %w: %s", err, strings.TrimSpace(out))
		}
		pids = fstatPIDs([]byte(out), addr, port)
	}
	if len(pids) == 0 {
		return nil, nil
	}
	// Two -o: ps of FreeBSD reads all after "pid=" as the header.
	out, err := run("ps", "-ax", "-o", "pid=", "-o", "uid=")
	if err != nil {
		return nil, fmt.Errorf("ps: %w: %s", err, strings.TrimSpace(out))
	}
	return pidUIDs([]byte(out), pids)
}

// statusFromFile: the status of the agent reads the file of the keeper (CheckStatus).
const statusFromFile = true
