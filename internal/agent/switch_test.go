package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/settings"
)

// fakeSwitcher records the stops and starts; err fails the stop; cancelled: the context of a stop had ended.
type fakeSwitcher struct {
	stops, starts int
	err           error
	cancelled     bool
}

func (f *fakeSwitcher) StopNebula(ctx context.Context) error {
	f.stops++
	if ctx.Err() != nil {
		f.cancelled = true
		return ctx.Err()
	}
	return f.err
}

func (f *fakeSwitcher) StartNebula(context.Context) error {
	f.starts++
	return nil
}

func switchAgent(t *testing.T, sw Switcher) *Agent {
	t.Helper()
	dir := t.TempDir()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, Switcher: sw})
	a.state = &State{DeviceID: "dev_1", DeviceName: "laptop"}
	return a
}

// self is the context of a call of the user of the agent.
func self() context.Context {
	return context.WithValue(withPeer(context.Background(), "me", uint32(os.Getuid())), callerKey{},
		caller{pid: 1, uid: uint32(os.Getuid()), start: 1})
}

// TestSwitch (ADR-0066): disconnect stops Nebula and writes the state (once); a failed stop leaves the device
// connected; connect removes the state and starts Nebula after the next step; a stop of a running step.
func TestSwitch(t *testing.T) {
	sw := &fakeSwitcher{}
	a := switchAgent(t, sw)
	l := &localService{a}
	set := func(on bool) error {
		_, err := l.SetConnected(self(), connect.NewRequest(&localv1.SetConnectedRequest{Connected: on}))
		return err
	}
	reported := 0
	a.lastReportFn = func(context.Context) { reported++ }
	cancelled := false
	cancel := context.CancelFunc(func() { cancelled = true })
	a.stepCancel.Store(&cancel)
	if err := set(false); err != nil {
		t.Fatal(err)
	}
	st, off := a.disconnected()
	if !off || st.By != "me" || sw.stops != 1 || !cancelled || reported != 1 {
		t.Fatalf("disconnect: %+v %v stops %d cancelled %v reported %d", st, off, sw.stops, cancelled, reported)
	}
	if s := a.Status(); s.GetDisconnectedMs() == 0 || s.GetDisconnectedBy() != "me" {
		t.Errorf("the status: %v", s)
	}
	if err := set(false); err != nil || sw.stops != 1 {
		t.Errorf("a second disconnect: %v %d", err, sw.stops)
	}
	if err := set(true); err != nil {
		t.Fatal(err)
	}
	if _, off := a.disconnected(); off || !a.startPending.Load() {
		t.Error("connect: still disconnected, or no start pending")
	}
	sw.err = errors.New("no")
	if err := set(false); err == nil {
		t.Fatal("a failed stop: disconnected")
	}
	if _, off := a.disconnected(); off {
		t.Error("a failed stop wrote the state")
	}
	b := switchAgent(t, nil)
	if _, err := (&localService{b}).SetConnected(self(), connect.NewRequest(&localv1.SetConnectedRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("no switcher: %v", err)
	}
}

// TestPermitsDisconnect (ADR-0066, P-09): allow by default; deny; the default is deny with a required exit node or
// the kill switch on; an admin can set allow explicitly.
func TestPermitsDisconnect(t *testing.T) {
	eff := func(kv ...string) map[string]settings.Effective {
		m, _ := settings.Resolve(nil)
		for i := 0; i < len(kv); i += 3 {
			m[kv[i]] = settings.Effective{Key: kv[i], Value: kv[i+1], Source: kv[i+2]}
		}
		return m
	}
	for _, c := range []struct {
		eff  map[string]settings.Effective
		want bool
	}{
		{eff(), true},
		{eff("connection.user_disconnect", `"deny"`, "network"), false},
		{eff("exit.mode", `"required"`, "group:x"), false},
		{eff("exit.kill_switch", `"on"`, "device"), false},
		{eff("exit.mode", `"required"`, "group:x", "connection.user_disconnect", `"allow"`, "network"), true},
	} {
		if got := permitsDisconnect(c.eff); got != c.want {
			t.Errorf("%v: %v", c.eff["connection.user_disconnect"], got)
		}
	}
}

// TestSwitchRight (ADR-0070, P-02): the user who joined the host may switch; another user needs switch-other
// (without polkit: refused).
func TestSwitchRight(t *testing.T) {
	a := switchAgent(t, &fakeSwitcher{})
	a.ownUID = os.Getuid() + 1
	ctx := stranger(4242, 100, 77)
	if err := a.switchRight(ctx, false); err == nil {
		t.Error("another user without polkit: granted")
	}
	a.state.JoinedBy = strconv.Itoa(4242)
	if err := a.switchRight(ctx, false); err != nil {
		t.Errorf("the user who joined: %v", err)
	}
}

// TestSwitchDamagedState (S-87, SR-2026-12-03): a file disconnected that the agent can not read keeps the units of
// Nebula stopped (their condition is the file); the agent treats it as a disconnect, so that connect removes it.
func TestSwitchDamagedState(t *testing.T) {
	sw := &fakeSwitcher{}
	a := switchAgent(t, sw)
	if err := os.WriteFile(a.path(disconnectedFile), []byte("{damaged"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, off := a.disconnected(); !off {
		t.Fatal("a damaged state is not a disconnect")
	}
	if _, err := (&localService{a}).SetConnected(self(), connect.NewRequest(&localv1.SetConnectedRequest{Connected: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.path(disconnectedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the damaged file after connect: %v", err)
	}
}

// TestSwitchCallerGone (S-78, SR-2026-12-03): a disconnect whose caller went away (its context ended) still stops
// Nebula and keeps the state: the switch does not depend on the context of the caller.
func TestSwitchCallerGone(t *testing.T) {
	sw := &fakeSwitcher{}
	a := switchAgent(t, sw)
	a.lastReportFn = func(context.Context) {}
	ctx, cancel := context.WithCancel(self())
	cancel()
	if _, err := (&localService{a}).SetConnected(ctx, connect.NewRequest(&localv1.SetConnectedRequest{})); err != nil {
		t.Fatalf("disconnect with an ended context: %v", err)
	}
	if _, off := a.disconnected(); !off || sw.cancelled || sw.stops != 1 {
		t.Errorf("after the disconnect: disconnected %v, cancelled %v, stops %d", off, sw.cancelled, sw.stops)
	}
}
