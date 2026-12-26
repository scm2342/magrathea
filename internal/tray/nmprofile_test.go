package tray

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// fakeNM is NetworkManager with one profile at most.
type fakeNM struct {
	available   bool
	profile     *NMProfile
	active      bool
	adds        int
	removes     int
	activates   int
	activateErr error
	modes       []string // the calls of SetDisconnect
	events      chan VPNEvent
}

func (f *fakeNM) VPNEvents(context.Context) <-chan VPNEvent { return f.events }

func (f *fakeNM) SetDisconnect(_ context.Context, _ NMProfile, mode string) error {
	f.modes = append(f.modes, mode)
	f.profile.Disconnect = mode
	return nil
}

func (f *fakeNM) Available(context.Context) bool { return f.available }

func (f *fakeNM) Profile(context.Context) (NMProfile, bool, error) {
	if f.profile == nil {
		return NMProfile{}, false, nil
	}
	return *f.profile, true, nil
}

func (f *fakeNM) Add(_ context.Context, network string) (NMProfile, error) {
	f.adds++
	f.profile = &NMProfile{Path: "/p/1", UUID: "uuid-1", Network: network}
	return *f.profile, nil
}

func (f *fakeNM) Remove(context.Context, NMProfile) error {
	f.removes++
	f.profile, f.active = nil, false
	return nil
}

func (f *fakeNM) Active(context.Context, NMProfile) (bool, error) { return f.active, nil }

func (f *fakeNM) Activate(context.Context, NMProfile) error {
	f.activates++
	if f.activateErr != nil {
		return f.activateErr
	}
	f.active = true
	return nil
}

type syncFixture struct {
	nm    *fakeNM
	s     *ProfileSync
	now   time.Time
	fresh *localv1.GetStatusResponse
	notes []Notification
}

func newSync(t *testing.T) *syncFixture {
	f := &syncFixture{nm: &fakeNM{available: true}, now: time.Unix(1000, 0)}
	f.s = &ProfileSync{NM: f.nm, State: filepath.Join(t.TempDir(), "nm-profile"),
		Status: func(context.Context) (*localv1.GetStatusResponse, error) { return f.fresh, nil },
		Notify: func(n Notification) { f.notes = append(f.notes, n) },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return f.now },
		Settle: 3 * time.Second, Pause: 10 * time.Second}
	return f
}

// step runs Step with st (also the fresh status) after d.
func (f *syncFixture) step(d time.Duration, st *localv1.GetStatusResponse) {
	f.now = f.now.Add(d)
	f.fresh = st
	f.s.Step(context.Background(), st)
}

func status(up, right bool) *localv1.GetStatusResponse {
	st := &localv1.GetStatusResponse{NetworkName: "home", SwitchRight: right, NebulaRunning: up, DisconnectPermitted: true}
	if !up {
		st.DisconnectedMs = 1
	}
	return st
}

// TestProfileAdd (ADR-0072): the profile only for a user with the switch right, when NetworkManager and the plugin
// are there; once.
func TestProfileAdd(t *testing.T) {
	f := newSync(t)
	f.nm.available = false
	f.step(time.Second, status(false, true))
	if f.nm.adds != 0 {
		t.Fatal("without NetworkManager or the plugin: a profile")
	}
	f.nm.available = true
	f.step(time.Second, status(false, false))
	if f.nm.adds != 0 {
		t.Fatal("a user without the switch right: a profile")
	}
	f.step(time.Second, status(false, true))
	f.step(time.Second, status(false, true))
	if f.nm.adds != 1 || f.nm.profile.Network != "home" {
		t.Fatalf("adds %d, profile %+v", f.nm.adds, f.nm.profile)
	}
}

// TestProfileDeleted: a user who deletes the profile turns it off; a new join adds it again.
func TestProfileDeleted(t *testing.T) {
	f := newSync(t)
	f.step(time.Second, status(false, true))
	f.nm.profile = nil // the user deleted it
	f.step(time.Second, status(false, true))
	f.step(time.Second, status(false, true))
	if f.nm.adds != 1 {
		t.Fatalf("the tray added the deleted profile again: adds %d", f.nm.adds)
	}
	f.step(time.Second, &localv1.GetStatusResponse{NotJoined: true}) // "Forget network"
	f.step(time.Second, status(false, true))                         // a new join
	if f.nm.adds != 2 {
		t.Fatalf("after a new join: adds %d", f.nm.adds)
	}
}

// TestProfileRemove: "Forget network" (not joined) and the loss of the switch right remove the profile.
func TestProfileRemove(t *testing.T) {
	f := newSync(t)
	f.step(time.Second, status(false, true))
	f.step(time.Second, &localv1.GetStatusResponse{NotJoined: true})
	if f.nm.removes != 1 || f.nm.profile != nil {
		t.Fatalf("not joined: removes %d", f.nm.removes)
	}
	f.step(time.Second, status(false, true))
	f.step(time.Second, status(false, false))
	if f.nm.removes != 2 {
		t.Fatalf("no switch right: removes %d", f.nm.removes)
	}
}

// TestProfileFollows: the tunnel is up and the profile is inactive (a connect by the CLI): the tray activates it
// after Settle and with a fresh status; a disconnect in the menu (the fresh status is down) is not undone.
func TestProfileFollows(t *testing.T) {
	f := newSync(t)
	f.step(time.Second, status(false, true)) // added
	f.step(time.Second, status(true, true))  // the CLI connects: inactive since now
	f.step(time.Second, status(true, true))
	if f.nm.activates != 0 {
		t.Fatal("activated before Settle")
	}
	f.step(3*time.Second, status(true, true))
	if f.nm.activates != 1 || len(f.notes) != 0 {
		t.Fatalf("activates %d, notes %v", f.nm.activates, f.notes)
	}
	// A disconnect in the menu: NetworkManager deactivates first, the agent then disconnects.
	f.nm.active = false
	f.step(time.Second, status(true, true))
	f.now = f.now.Add(20 * time.Second)
	f.fresh = status(false, true)
	f.s.Step(context.Background(), status(true, true)) // an old status, but the fresh one is down
	if f.nm.activates != 1 {
		t.Fatal("the tray undid a disconnect in the menu")
	}
}

// TestProfileRefused: a disconnect in the menu that the agent refuses (the setting deny): the tray activates the
// profile again and tells the reason.
func TestProfileRefused(t *testing.T) {
	f := newSync(t)
	deny := status(true, true)
	deny.DisconnectPermitted = false
	f.step(time.Second, deny) // added
	f.nm.active = true
	f.step(time.Second, deny)
	f.nm.active = false // the menu: disconnect; the agent refused
	f.step(time.Second, deny)
	f.step(4*time.Second, deny)
	if f.nm.activates != 1 || len(f.notes) != 1 || f.notes[0].Key != "nm-refused" {
		t.Fatalf("activates %d, notes %v", f.nm.activates, f.notes)
	}
	// Pause: a plugin that fails at once is not activated again in a loop.
	f.nm.active = false
	f.step(time.Second, deny)
	f.step(4*time.Second, deny)
	if f.nm.activates != 1 {
		t.Fatalf("activated again before Pause: %d", f.nm.activates)
	}
	f.step(10*time.Second, deny)
	if f.nm.activates != 2 {
		t.Fatalf("after Pause: %d", f.nm.activates)
	}
}

// TestProfileActivateErrorOnce: the same error of NetworkManager (for example a plugin that it refuses) is in the log
// once, not at each try (a NixOS desktop with NetworkManager 1.58: a warning every 35 seconds).
func TestProfileActivateErrorOnce(t *testing.T) {
	f := newSync(t)
	var log bytes.Buffer
	f.s.Log = slog.New(slog.NewTextHandler(&log, nil))
	f.nm.activateErr = errors.New("The 'magrathea' plugin doesn't support private connections.")
	f.step(time.Second, status(false, true)) // added
	f.step(time.Second, status(true, true))
	for i := 0; i < 5; i++ {
		f.step(11*time.Second, status(true, true))
	}
	if f.nm.activates < 3 {
		t.Fatalf("activates %d: the tray tries again", f.nm.activates)
	}
	if n := strings.Count(log.String(), "private connections"); n != 1 {
		t.Errorf("the error %d times in the log:\n%s", n, log.String())
	}
}

// TestProfileDisconnectMode (ADR-0084): the tray writes the preference of the user (switch or ignore) into vpn.data
// of the profile, once for each change.
func TestProfileDisconnectMode(t *testing.T) {
	f := newSync(t)
	mode := ""
	f.s.Disconnect = func() string { return mode }
	f.step(time.Second, status(true, true)) // adds the profile
	f.step(time.Second, status(true, true))
	if len(f.nm.modes) != 0 {
		t.Fatalf("the default switch written: %v", f.nm.modes)
	}
	mode = "ignore"
	f.step(time.Second, status(true, true))
	f.step(time.Second, status(true, true))
	if strings.Join(f.nm.modes, ",") != "ignore" {
		t.Fatalf("modes %v", f.nm.modes)
	}
	mode = "switch"
	f.step(time.Second, status(true, true))
	if strings.Join(f.nm.modes, ",") != "ignore,switch" {
		t.Fatalf("modes %v", f.nm.modes)
	}
}

// countNM is fakeNM for another goroutine, with the number of the calls of Profile.
type countNM struct {
	mu sync.Mutex
	fakeNM
	profiles int
}

func (c *countNM) Profile(ctx context.Context) (NMProfile, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.profiles++
	return c.fakeNM.Profile(ctx)
}

func (c *countNM) Add(ctx context.Context, network string) (NMProfile, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakeNM.Add(ctx, network)
}

func (c *countNM) Activate(ctx context.Context, p NMProfile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakeNM.Activate(ctx, p)
}

func (c *countNM) Active(ctx context.Context, p NMProfile) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fakeNM.Active(ctx, p)
}

func (c *countNM) counts() (profiles, adds, activates int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.profiles, c.adds, c.activates
}

// TestRunProfileSyncFeed (TRAY-06, plan 67 B17): the sync uses the status of the loop of the tray: no poll of the
// agent and of all profiles each 5 seconds. An idle sync makes no calls; only an activation that waits for the settle
// time asks the agent again.
func TestRunProfileSyncFeed(t *testing.T) {
	nm := &countNM{fakeNM: fakeNM{available: true}}
	var mu sync.Mutex
	asked := 0
	s := &ProfileSync{NM: nm, State: filepath.Join(t.TempDir(), "nm-profile"),
		Status: func(context.Context) (*localv1.GetStatusResponse, error) {
			mu.Lock()
			defer mu.Unlock()
			asked++
			return status(true, true), nil
		},
		Notify: func(Notification) {}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Settle: 20 * time.Millisecond, Pause: time.Millisecond}
	feed := NewStatusFeed()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunProfileSync(ctx, s, feed.C(), time.Hour); close(done) }()
	feed.Send(status(false, true))
	waitFor(t, "the profile", func() bool { _, adds, _ := nm.counts(); return adds == 1 })
	time.Sleep(100 * time.Millisecond) // idle
	if p, _, _ := nm.counts(); p != 1 {
		t.Errorf("%d reads of the profiles without a new status", p)
	}
	mu.Lock()
	if asked != 0 {
		t.Errorf("%d polls of the agent without an activation", asked)
	}
	mu.Unlock()
	// The tunnel is up (a connect by the CLI): one new status; the activation comes after the settle time.
	feed.Send(status(true, true))
	waitFor(t, "the activation", func() bool { _, _, a := nm.counts(); return a == 1 })
	cancel()
	<-done
}

// TestProfileConnectFailed (TRAY-14, plan 67 B17): a connect in the network menu that fails gives a notification with
// the reason that the status of the agent has (a condition that needs attention), else the place of the details. A
// failure of an activation by the tray itself gives none (the log has it).
func TestProfileConnectFailed(t *testing.T) {
	f := newSync(t)
	st := status(false, true)
	st.DisconnectedMs = 0
	st.RenewalRefused, st.UserDevice = "idle", true
	f.s.Event(VPNEvent{Failed: true}, st)
	if len(f.notes) != 1 || f.notes[0].Key != "nm-failed" || f.notes[0].Title != "Magrathea: the network menu did not connect" ||
		!strings.Contains(f.notes[0].Body, "Log in on this device: the server nodes refuse new certificates") {
		t.Fatalf("the notification: %+v", f.notes)
	}
	f.s.Event(VPNEvent{}, st) // another state: no notification
	if len(f.notes) != 1 {
		t.Errorf("a notification for another state: %+v", f.notes)
	}
	f.s.Event(VPNEvent{Failed: true}, connected())
	if len(f.notes) != 2 || !strings.Contains(f.notes[1].Body, "Open Magrathea for the details") ||
		!strings.Contains(f.notes[1].Body, "component=nm-plugin") {
		t.Errorf("without a condition: %+v", f.notes)
	}
	f.s.lastActivate = f.now.Add(-10 * time.Second)
	f.s.Event(VPNEvent{Failed: true}, st)
	if len(f.notes) != 2 {
		t.Errorf("a notification for an activation by the tray: %+v", f.notes[2:])
	}
}

// TestProfileAccessEnded (plan 68 §5, USE-12): after the end of the network access the plugin reports a failed login;
// the tray does not activate the profile while Nebula runs with the bootstrap certificate, its notification opens the
// login, and after the login the tray activates the profile again.
func TestProfileAccessEnded(t *testing.T) {
	f := newSync(t)
	ended := status(true, true)
	ended.UserDevice, ended.ConfirmLimitMs, ended.AccessEndedMs = true, 8*3600_000, 1
	f.step(time.Second, status(false, true)) // added
	for range 3 {
		f.step(5*time.Second, ended)
	}
	if f.nm.activates != 0 {
		t.Fatal("activated after the end of the network access")
	}
	f.s.Event(VPNEvent{Failed: true}, ended)
	if len(f.notes) != 1 || f.notes[0].Page != "login" || !strings.HasPrefix(f.notes[0].Body, "Network access ended") {
		t.Fatalf("the notification: %+v", f.notes)
	}
	f.step(time.Second, status(true, true)) // the login: the access continues
	f.step(5*time.Second, status(true, true))
	if f.nm.activates != 1 {
		t.Fatalf("activates %d after the login", f.nm.activates)
	}
}
