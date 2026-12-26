package nmplugin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// fakeAgent is the agent socket: switches records the calls of SetConnected; status is the current status, and a
// change wakes WatchStatus.
type fakeAgent struct {
	mu       sync.Mutex
	switches []bool
	users    []string // the user of each switch (S-132)
	err      error    // the error of SetConnected
	status   *localv1.GetStatusResponse
	changed  chan struct{}
}

func newAgent(st *localv1.GetStatusResponse) *fakeAgent {
	return &fakeAgent{status: st, changed: make(chan struct{}, 1)}
}

func (f *fakeAgent) SetConnectedFor(_ context.Context, on bool, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.switches = append(f.switches, on)
	f.users = append(f.users, user)
	return f.err
}

func (f *fakeAgent) set(st *localv1.GetStatusResponse) {
	f.mu.Lock()
	f.status = st
	f.mu.Unlock()
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *fakeAgent) WatchStatus(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string, error) {
	hash := func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case AccessEnded(f.status, time.Now()):
			return "ended"
		case Up(f.status):
			return "up"
		}
		return "down"
	}
	if h := hash(); h != known {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.status, h, nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case <-t.C:
	case <-f.changed:
	}
	h := hash()
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, h, nil
}

// fakeSignals records the signals.
type fakeSignals struct {
	mu       sync.Mutex
	states   []uint32
	configs  []map[string]dbus.Variant
	failures []uint32
}

func (s *fakeSignals) StateChanged(st uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states = append(s.states, st)
}

func (s *fakeSignals) Config(c map[string]dbus.Variant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configs = append(s.configs, c)
}

func (s *fakeSignals) Failure(r uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, r)
}

func (s *fakeSignals) snapshot() ([]uint32, int, []uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.states), len(s.configs), slices.Clone(s.failures)
}

var (
	up   = &localv1.GetStatusResponse{NebulaRunning: true}
	down = &localv1.GetStatusResponse{NebulaRunning: false, DisconnectedMs: 1}
)

func newPlugin(a *fakeAgent, s *fakeSignals) *Plugin {
	p := New(func(context.Context) (Agent, error) { return a, nil }, s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.UpTimeout = 300 * time.Millisecond
	p.Retry = 10 * time.Millisecond
	return p
}

// profile is the settings of a profile with the permissions of one user (S-132).
func profile(users ...string) map[string]map[string]dbus.Variant {
	var perms []string
	for _, u := range users {
		perms = append(perms, "user:"+u+":")
	}
	return map[string]map[string]dbus.Variant{"connection": {"permissions": dbus.MakeVariant(perms)}}
}

func waitState(t *testing.T, p *Plugin, want uint32) {
	t.Helper()
	for range 200 {
		if p.State() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("state %d, want %d", p.State(), want)
}

func ended(p *Plugin) bool {
	select {
	case <-p.Done():
		return true
	case <-time.After(time.Second):
		return false
	}
}

// TestConfig (the spike nm-plugin): no TUN, no IP configuration, the gateway 127.0.0.1 in network byte order.
func TestConfig(t *testing.T) {
	c := Config()
	if _, ok := c["tundev"]; ok {
		t.Error("tundev: NetworkManager would take the interface of Nebula")
	}
	if c["has-ip4"].Value() != false || c["has-ip6"].Value() != false {
		t.Errorf("has-ip4, has-ip6: %v %v", c["has-ip4"], c["has-ip6"])
	}
	gw, _ := c["gateway"].Value().(uint32)
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], gw)
	if b != [4]byte{127, 0, 0, 1} {
		t.Errorf("gateway %v", b)
	}
}

// TestConnect: the switch of the agent, the configuration and "started" when the tunnel is up; a disconnect outside
// of NetworkManager (the CLI, the tray) ends the plugin with "stopped".
func TestConnect(t *testing.T) {
	a, s := newAgent(down), &fakeSignals{}
	p := newPlugin(a, s)
	if err := p.Connect(profile("alice")); err != nil {
		t.Fatal(err)
	}
	if err := p.Connect(profile("alice")); err == nil {
		t.Error("a second Connect: no error")
	}
	time.Sleep(20 * time.Millisecond)
	if st, n, _ := s.snapshot(); n != 0 || !slices.Equal(st, []uint32{StateStarting}) {
		t.Fatalf("before the tunnel is up: states %v, configs %d", st, n)
	}
	a.set(up)
	waitState(t, p, StateStarted)
	if st, n, f := s.snapshot(); n != 1 || len(f) != 0 || !slices.Equal(st, []uint32{StateStarting, StateStarted}) {
		t.Fatalf("started: states %v, configs %d, failures %v", st, n, f)
	}
	if !slices.Equal(a.switches, []bool{true}) {
		t.Errorf("switches %v", a.switches)
	}
	a.set(down)
	if !ended(p) {
		t.Fatal("a disconnect outside of NetworkManager: the plugin did not stop")
	}
	if st, _, _ := s.snapshot(); st[len(st)-1] != StateStopped {
		t.Errorf("states %v", st)
	}
}

// TestConnectRefused: the agent refuses the switch (for example not joined): a failure and "stopped".
func TestConnectRefused(t *testing.T) {
	a, s := newAgent(down), &fakeSignals{}
	a.err = errors.New("agent: not joined")
	p := newPlugin(a, s)
	_ = p.Connect(profile("alice"))
	if !ended(p) {
		t.Fatal("the plugin did not stop")
	}
	st, n, f := s.snapshot()
	if n != 0 || !slices.Equal(f, []uint32{FailureConnectFailed}) || st[len(st)-1] != StateStopped {
		t.Errorf("states %v, configs %d, failures %v", st, n, f)
	}
}

// TestConnectNotUp: the agent connects, but the tunnel does not come up in time.
func TestConnectNotUp(t *testing.T) {
	a, s := newAgent(down), &fakeSignals{}
	p := newPlugin(a, s)
	_ = p.Connect(profile("alice"))
	if !ended(p) {
		t.Fatal("the plugin did not stop")
	}
	if _, n, f := s.snapshot(); n != 0 || !slices.Equal(f, []uint32{FailureConnectFailed}) {
		t.Errorf("configs %d, failures %v", n, f)
	}
}

// TestDisconnect: the switch "disconnected"; a refusal of the agent (the setting deny) goes to NetworkManager as an
// error, and the plugin stops also then (ADR-0072: the tray activates the profile again).
func TestDisconnect(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		a, s := newAgent(up), &fakeSignals{}
		p := newPlugin(a, s)
		_ = p.Connect(profile("alice"))
		waitState(t, p, StateStarted)
		if refuse {
			a.err = errors.New("agent: this device is always on")
		}
		err := p.Disconnect(context.Background())
		if (err != nil) != refuse {
			t.Errorf("refuse %v: error %v", refuse, err)
		}
		if !ended(p) {
			t.Fatalf("refuse %v: the plugin did not stop", refuse)
		}
		if !slices.Equal(a.switches, []bool{true, false}) {
			t.Errorf("refuse %v: switches %v", refuse, a.switches)
		}
		st, _, _ := s.snapshot()
		if st[len(st)-2] != StateStopping || st[len(st)-1] != StateStopped {
			t.Errorf("refuse %v: states %v", refuse, st)
		}
	}
}

// TestUp: the rule of "up".
func TestUp(t *testing.T) {
	for _, c := range []struct {
		st   *localv1.GetStatusResponse
		want bool
	}{
		{nil, false},
		{up, true},
		{&localv1.GetStatusResponse{NebulaRunning: true, NotJoined: true}, false},
		{&localv1.GetStatusResponse{NebulaRunning: true, DisconnectedMs: 5}, false},
		{&localv1.GetStatusResponse{}, false},
	} {
		if Up(c.st) != c.want {
			t.Errorf("Up(%v) = %v", c.st, !c.want)
		}
	}
}

// TestConnectUser (S-132, SR-2026-12-05): the plugin switches only for the one user of the permissions of the profile;
// a profile without exactly one user is refused (another user could add an own profile).
func TestConnectUser(t *testing.T) {
	for _, users := range [][]string{nil, {"alice", "bob"}} {
		a, s := newAgent(up), &fakeSignals{}
		p := newPlugin(a, s)
		if err := p.Connect(profile(users...)); err == nil {
			t.Errorf("a profile for %v: no error", users)
		}
		if len(a.switches) != 0 {
			t.Errorf("a profile for %v: switches %v", users, a.switches)
		}
	}
	a, s := newAgent(up), &fakeSignals{}
	p := newPlugin(a, s)
	if err := p.Connect(profile("alice")); err != nil {
		t.Fatal(err)
	}
	waitState(t, p, StateStarted)
	_ = p.Disconnect(context.Background())
	if !slices.Equal(a.users, []string{"alice", "alice"}) {
		t.Errorf("the users of the switches: %v", a.users)
	}
}

// TestPluginDisconnectWithoutUser (S-156, SR-2026-12-05b): after a refused Connect (a profile without exactly one
// user), Disconnect does not switch the agent: without a user, the agent took the call as one of root.
func TestPluginDisconnectWithoutUser(t *testing.T) {
	for _, users := range [][]string{nil, {"alice", "bob"}} {
		a, s := newAgent(up), &fakeSignals{}
		p := newPlugin(a, s)
		_ = p.Connect(profile(users...))
		_ = p.Disconnect(context.Background())
		if len(a.switches) != 0 {
			t.Errorf("a profile for %v: switches %v, users %q", users, a.switches, a.users)
		}
		if !ended(p) {
			t.Errorf("a profile for %v: the plugin did not stop", users)
		}
	}
}

// profileWith is a profile of alice with its UUID and vpn.data.
func profileWith(data map[string]string) map[string]map[string]dbus.Variant {
	s := profile("alice")
	s["connection"]["uuid"] = dbus.MakeVariant("uuid-1")
	s["vpn"] = map[string]dbus.Variant{"data": dbus.MakeVariant(data)}
	return s
}

// TestDisconnectNotByPerson (the bug of 2026-12-09, ADR-0084): NetworkManager deactivates the profile itself (the
// sleep, the loss of the device of the base connection): the plugin stops and does not switch the agent. A
// deactivation by a person (no such reason) switches as before.
func TestDisconnectNotByPerson(t *testing.T) {
	for _, tc := range []struct {
		reason string
		want   []bool
	}{
		{"", []bool{true, false}},
		{"the system prepares for sleep", []bool{true}},
		{"the device of the base connection is not active", []bool{true}},
	} {
		a, s := newAgent(up), &fakeSignals{}
		p := newPlugin(a, s)
		var asked string
		p.Why = func(_ context.Context, uuid string) string { asked = uuid; return tc.reason }
		if err := p.Connect(profileWith(map[string]string{"network": "home"})); err != nil {
			t.Fatal(err)
		}
		waitState(t, p, StateStarted)
		if err := p.Disconnect(context.Background()); err != nil {
			t.Errorf("%q: %v", tc.reason, err)
		}
		if !ended(p) {
			t.Fatalf("%q: the plugin did not stop", tc.reason)
		}
		if asked != "uuid-1" {
			t.Errorf("%q: the reason of the profile %q", tc.reason, asked)
		}
		if !slices.Equal(a.switches, tc.want) {
			t.Errorf("%q: switches %v, want %v", tc.reason, a.switches, tc.want)
		}
	}
}

// TestDisconnectIgnore (ADR-0084): vpn.data disconnect=ignore: the network menu does not control the agent; an
// unknown value is refused.
func TestDisconnectIgnore(t *testing.T) {
	a, s := newAgent(up), &fakeSignals{}
	p := newPlugin(a, s)
	if err := p.Connect(profileWith(map[string]string{"network": "home", "disconnect": "ignore"})); err != nil {
		t.Fatal(err)
	}
	waitState(t, p, StateStarted)
	if err := p.Disconnect(context.Background()); err != nil || !ended(p) {
		t.Fatalf("disconnect: %v", err)
	}
	if !slices.Equal(a.switches, []bool{true}) {
		t.Errorf("switches %v", a.switches)
	}
	p = newPlugin(newAgent(up), &fakeSignals{})
	if err := p.Connect(profileWith(map[string]string{"disconnect": "maybe"})); err == nil {
		t.Error("an unknown value of disconnect")
	}
}

// TestDisconnectModeChanged (ADR-0084, the VM test nm-plugin): the tray changes vpn.data disconnect while the
// connection runs; the plugin reads the current value at Disconnect, not the value of Connect.
func TestDisconnectModeChanged(t *testing.T) {
	a, s := newAgent(up), &fakeSignals{}
	p := newPlugin(a, s)
	p.Mode = func(_ context.Context, uuid string) string {
		if uuid != "uuid-1" {
			t.Errorf("the mode of %q", uuid)
		}
		return DisconnectIgnore
	}
	if err := p.Connect(profileWith(map[string]string{"network": "home"})); err != nil {
		t.Fatal(err)
	}
	waitState(t, p, StateStarted)
	if err := p.Disconnect(context.Background()); err != nil || !ended(p) {
		t.Fatalf("disconnect: %v", err)
	}
	if !slices.Equal(a.switches, []bool{true}) {
		t.Errorf("switches %v", a.switches)
	}
}

// TestAccessEnded (plan 68 §5, USE-12): after the end of the network access the plugin reports a failed login and
// stops (Nebula runs with the bootstrap certificate); a connect after the end fails at once with the same reason.
func TestAccessEnded(t *testing.T) {
	a, s := newAgent(up), &fakeSignals{}
	p := newPlugin(a, s)
	if err := p.Connect(profile("alice")); err != nil {
		t.Fatal(err)
	}
	waitState(t, p, StateStarted)
	a.set(&localv1.GetStatusResponse{NebulaRunning: true, UserDevice: true, ConfirmLimitMs: 8 * 3600_000,
		ConfirmDueMs: time.Now().Add(-time.Minute).UnixMilli()})
	if !ended(p) {
		t.Fatal("the network access ended: the plugin did not stop")
	}
	if _, _, f := s.snapshot(); !slices.Equal(f, []uint32{FailureLoginFailed}) {
		t.Errorf("failures %v", f)
	}

	marked := &localv1.GetStatusResponse{NebulaRunning: true, UserDevice: true, AccessEndedMs: 1}
	a, s = newAgent(marked), &fakeSignals{}
	p = newPlugin(a, s)
	p.UpTimeout = 5 * time.Second
	if err := p.Connect(profile("alice")); err != nil {
		t.Fatal(err)
	}
	if !ended(p) {
		t.Fatal("a connect after the end: the plugin waited")
	}
	if _, _, f := s.snapshot(); !slices.Equal(f, []uint32{FailureLoginFailed}) {
		t.Errorf("failures %v", f)
	}
}
