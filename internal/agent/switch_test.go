package agent

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/gateway"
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
	windowsLater(t, "c", "the user of a socket peer is a SID")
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
	windowsLater(t, "c", "the user of a socket peer is a SID")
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
	windowsLater(t, "c", "the user of a socket peer is a SID")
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

// TestForgetStopFails (S-77, SR-2026-12-03): after a sent self-revocation a failed stop of Nebula does not keep the
// state (the device is revoked); a forget on this host only keeps the state when Nebula does not stop.
func TestForgetStopFails(t *testing.T) {
	sw := &fakeSwitcher{err: errors.New("no polkit rule")}
	a := switchAgent(t, sw)
	if err := os.WriteFile(a.path("agent.json"), []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := a.deleteNetwork(context.Background(), false); err == nil {
		t.Error("a local forget with a failed stop deleted the state")
	}
	if _, err := os.Stat(a.path("agent.json")); err != nil {
		t.Fatalf("the state after a failed local forget: %v", err)
	}
	if _, err := a.deleteNetwork(context.Background(), true); err != nil {
		t.Fatalf("a revoked device with a failed stop: %v", err)
	}
	if _, err := os.Stat(a.path("agent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state of a revoked device after the forget: %v", err)
	}
}

// TestForgetInterrupted (S-79, SR-2026-12-03): without a Switcher, forget is refused (Nebula would keep running); an
// agent that starts with the marker forgotten and a state completes the deletion.
func TestForgetInterrupted(t *testing.T) {
	a := switchAgent(t, nil)
	a.state.NetworkName = "home"
	if _, err := a.Forget(context.Background(), "home", true, "me"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("forget without a Switcher: %v", err)
	}
	b := switchAgent(t, &fakeSwitcher{})
	for _, f := range []string{"agent.json", forgottenFile, "agent-key.cred"} {
		if err := os.WriteFile(b.path(f), []byte("{}"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.completeForget(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.path("agent.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state after the completion: %v", err)
	}
	if _, err := os.Stat(b.path("agent-key.cred")); err != nil {
		t.Errorf("the credentials of the host: %v", err)
	}
}

// TestStatusSwitchRight (ADR-0072): the status says whether the caller may switch without switch-other, so that the
// tray adds the profile of NetworkManager only for such a user. The rule of joinerRight, without polkit.
func TestStatusSwitchRight(t *testing.T) {
	windowsLater(t, "c", "the user of a socket peer is a SID")
	a := switchAgent(t, &fakeSwitcher{})
	a.ownUID = os.Getuid() + 1
	l := &localService{a}
	ctx := stranger(4242, 100, 77)
	get := func() bool {
		r, err := l.GetStatus(ctx, connect.NewRequest(&localv1.GetStatusRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		w, err := l.WatchStatus(ctx, connect.NewRequest(&localv1.WatchStatusRequest{WaitMs: 1}))
		if err != nil {
			t.Fatal(err)
		}
		if r.Msg.GetSwitchRight() != w.Msg.GetStatus().GetSwitchRight() {
			t.Fatal("GetStatus and WatchStatus differ")
		}
		return r.Msg.GetSwitchRight()
	}
	if get() {
		t.Error("another user: switch right")
	}
	a.state.JoinedBy = strconv.Itoa(4242)
	if !get() {
		t.Error("the user who joined: no switch right")
	}
	a.ownUID = os.Getuid()
	if r, _ := l.GetStatus(self(), connect.NewRequest(&localv1.GetStatusRequest{})); !r.Msg.GetSwitchRight() {
		t.Error("the user of the agent: no switch right")
	}
}

// TestSwitchForUser (S-132, SR-2026-12-05): the NetworkManager plugin (root) switches for the user of the profile; the
// agent applies the rule of the joiner to that user. Another caller than root can not name a user.
func TestSwitchForUser(t *testing.T) {
	windowsLater(t, "c", "the user of a socket peer is a SID")
	a := switchAgent(t, &fakeSwitcher{})
	a.ownUID = os.Getuid() + 1
	a.lastReportFn = func(context.Context) {}
	l := &localService{a}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	root := context.WithValue(withPeer(context.Background(), "root", 0), callerKey{}, caller{pid: 1, uid: 0, start: 1})
	set := func(ctx context.Context, forUser string) error {
		_, err := l.SetConnected(ctx, connect.NewRequest(&localv1.SetConnectedRequest{Connected: false, ForUser: forUser}))
		return err
	}
	if err := set(root, me.Username); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("root for a user who may not switch: %v", err)
	}
	if err := set(root, "no-such-user-magrathea"); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("root for an unknown user: %v", err)
	}
	if err := set(stranger(4242, 100, 77), me.Username); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another caller than root names a user: %v", err)
	}
	a.state.JoinedBy = me.Uid
	if err := set(root, me.Username); err != nil {
		t.Errorf("root for the user who joined: %v", err)
	}
	if st, ok := a.disconnected(); !ok || st.By != me.Username {
		t.Errorf("the disconnect by %q (%v), want %q", st.By, ok, me.Username)
	}
}

// stopCheck is a Switcher that records whether the routing file and the status file of the keeper were gone when
// Nebula stopped (S-264).
type stopCheck struct {
	routing, status string
	routingGone     bool
	statusGone      bool
}

func (s *stopCheck) StopNebula(context.Context) error {
	_, err := os.Stat(s.routing)
	s.routingGone = errors.Is(err, os.ErrNotExist)
	_, err = os.Stat(s.status)
	s.statusGone = errors.Is(err, os.ErrNotExist)
	return nil
}

func (s *stopCheck) StartNebula(context.Context) error { return nil }

// TestS264ForgetReleasesHost (SR-2026-12-12): "Forget network" removes the routing file before Nebula stops, and
// waits until the keeper of magrathea nebula removed its status file (then it removed the kill switch and the rules
// of the full tunnel). Before the fix Nebula stopped with the rules in place, and they stayed until a reboot.
func TestS264ForgetReleasesHost(t *testing.T) {
	sw := &stopCheck{}
	a := switchAgent(t, sw)
	gen := a.path("gen-1")
	if err := os.MkdirAll(gen, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gen-1", a.path("current")); err != nil {
		t.Fatal(err)
	}
	sw.routing = filepath.Join(gen, gateway.FileName)
	sw.status = filepath.Join(filepath.Dir(a.opt.NebulaSocket), gateway.StatusFile)
	for _, f := range []string{sw.routing, sw.status} {
		if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The keeper: it removes the status file at its next step after the routing file is gone.
	go func() {
		for {
			if _, err := os.Stat(sw.routing); errors.Is(err, os.ErrNotExist) {
				time.Sleep(50 * time.Millisecond)
				_ = os.Remove(sw.status)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if _, err := a.deleteNetwork(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !sw.routingGone || !sw.statusGone {
		t.Errorf("at the stop of Nebula: routing file gone %v, status file gone %v", sw.routingGone, sw.statusGone)
	}
}

// TestS283ForgetWithoutKeeper (SR-2026-12-13): "Forget network" while magrathea nebula does not run (a disconnect, a
// stopped unit): no keeper removes the kill switch and the rules of the full tunnel. The forget completes and reports
// that the rules of the host stay (before the fix only a line in the log of the agent said it).
func TestS283ForgetWithoutKeeper(t *testing.T) {
	defer func(w time.Duration) { releaseWait = w }(releaseWait)
	releaseWait = 100 * time.Millisecond
	sw := &stopCheck{}
	a := switchAgent(t, sw)
	gen := a.path("gen-1")
	if err := os.MkdirAll(gen, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gen-1", a.path("current")); err != nil {
		t.Fatal(err)
	}
	sw.routing = filepath.Join(gen, gateway.FileName)
	sw.status = filepath.Join(filepath.Dir(a.opt.NebulaSocket), gateway.StatusFile)
	for _, f := range []string{sw.routing, sw.status} {
		if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stay, err := a.deleteNetwork(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !stay {
		t.Error("the forget does not report that the rules of the host stay")
	}
}
