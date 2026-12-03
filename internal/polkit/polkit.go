// Package polkit asks polkit whether a process may do an action (ADR-0069, ADR-0070; plan 41 §2.7): the D-Bus call
// CheckAuthorization of org.freedesktop.PolicyKit1 with the subject unix-process (the PID, its start time and its
// UID). Polkit compares the start time with the process itself, so a PID that a new process took again does not get
// the answer of the old process (P-04 of the review of plan 41).
package polkit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
)

// Subject is the calling process.
type Subject struct {
	PID       uint32
	StartTime uint64 // field 22 of /proc/<pid>/stat (clock ticks after the boot)
	UID       uint32
}

// Result is the answer of polkit.
type Result struct {
	Authorized bool
	Challenge  bool // polkit would ask for a password (the call was without interaction)
}

// Checker asks polkit; the system bus is opened at the first call, for the life of the process (not with the
// context of a call: godbus closes a connection when its context ends), and again after a loss.
type Checker struct {
	mu   sync.Mutex
	conn *dbus.Conn
}

// bus returns the connection to the system bus.
func (c *Checker) bus() (*dbus.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn.Connected() {
		return c.conn, nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("polkit: the system bus: %w", err)
	}
	c.conn = conn
	return conn, nil
}

// flagAllowUserInteraction is the flag of CheckAuthorization that lets polkit ask the user for a password.
const flagAllowUserInteraction = 1

// Check asks polkit whether the subject may do the action. interactive: polkit may show its password dialog.
func (c *Checker) Check(ctx context.Context, s Subject, action string, interactive bool) (Result, error) {
	conn, err := c.bus()
	if err != nil {
		return Result{}, err
	}
	subject := struct {
		Kind    string
		Details map[string]dbus.Variant
	}{"unix-process", map[string]dbus.Variant{
		"pid":        dbus.MakeVariant(s.PID),
		"start-time": dbus.MakeVariant(s.StartTime),
		"uid":        dbus.MakeVariant(int32(s.UID)),
	}}
	var flags uint32
	if interactive {
		flags = flagAllowUserInteraction
	}
	var out struct {
		Authorized bool
		Challenge  bool
		Details    map[string]string
	}
	obj := conn.Object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority")
	call := obj.CallWithContext(ctx, "org.freedesktop.PolicyKit1.Authority.CheckAuthorization", 0, subject, action,
		map[string]string{}, flags, "")
	if call.Err != nil {
		return Result{}, fmt.Errorf("polkit: %w", call.Err)
	}
	if err := call.Store(&out); err != nil {
		return Result{}, fmt.Errorf("polkit: the answer: %w", err)
	}
	return Result{Authorized: out.Authorized, Challenge: out.Challenge}, nil
}

// Changed returns a channel that gets a value when the authorizations of polkit change (its signal Changed), so that
// a cache ends. Nil when the system bus is not open.
func (c *Checker) Changed(ctx context.Context) (<-chan struct{}, error) {
	conn, err := c.bus()
	if err != nil {
		return nil, err
	}
	if err := conn.AddMatchSignal(dbus.WithMatchInterface("org.freedesktop.PolicyKit1.Authority"),
		dbus.WithMatchMember("Changed")); err != nil {
		return nil, err
	}
	sig := make(chan *dbus.Signal, 8)
	conn.Signal(sig)
	out := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case s := <-sig:
				if s != nil && s.Name == "org.freedesktop.PolicyKit1.Authority.Changed" {
					select {
					case out <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	return out, nil
}

// ProcStartTime returns the start time and the real UID of the process pid from /proc (fields of stat and status).
func ProcStartTime(pid uint32) (start uint64, uid uint32, err error) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return 0, 0, err
	}
	start, err = parseStat(string(b))
	if err != nil {
		return 0, 0, err
	}
	st, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/status")
	if err != nil {
		return 0, 0, err
	}
	uid, err = parseStatusUID(string(st))
	return start, uid, err
}

// parseStat returns field 22 (starttime) of /proc/<pid>/stat. The name of the command (field 2) can have spaces and
// parentheses: the fields after it start after its last ")".
func parseStat(s string) (uint64, error) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errors.New("polkit: /proc/<pid>/stat: no ')'")
	}
	f := strings.Fields(s[i+1:])
	// f[0] is field 3 (state): field 22 is f[19].
	if len(f) < 20 {
		return 0, errors.New("polkit: /proc/<pid>/stat: too few fields")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// parseStatusUID returns the real UID of the line "Uid:" of /proc/<pid>/status.
func parseStatusUID(s string) (uint32, error) {
	for _, l := range strings.Split(s, "\n") {
		if rest, ok := strings.CutPrefix(l, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) == 0 {
				break
			}
			u, err := strconv.ParseUint(f[0], 10, 32)
			return uint32(u), err
		}
	}
	return 0, errors.New("polkit: /proc/<pid>/status: no Uid")
}
