package tray

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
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
}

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
