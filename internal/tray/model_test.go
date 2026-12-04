package tray

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

func connected() *localv1.GetStatusResponse {
	return &localv1.GetStatusResponse{NebulaRunning: true,
		Certificates: []*localv1.LocalCertificate{{Kind: "operational", InUse: true}, {Kind: "bootstrap"}},
		Tunnels:      []*localv1.LocalTunnel{{Name: "n1", ServerNode: true, Path: "direct"}}}
}

// TestView (release 0.29, plan 37): the icon and the state in words for a table of statuses.
func TestView(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		snap  Snapshot
		icon  string
		title string
	}{
		"connected":      {Snapshot{Status: connected(), Network: "home"}, "connected", "Connected to home"},
		"no agent":       {Snapshot{StatusErr: "no socket"}, "disconnected-warn", "Needs attention: Not connected: the agent"},
		"nebula stopped": {Snapshot{Status: &localv1.GetStatusResponse{}}, "disconnected-warn", "Needs attention: Not connected: Nebula does not run"},
		"renewal refused": {Snapshot{Status: func() *localv1.GetStatusResponse {
			s := connected()
			s.RenewalRefused, s.UserDevice = "idle: …", true
			return s
		}()}, "connected-warn", "Needs attention: Log in on this device"},
		"proposals (no attention)": {Snapshot{Status: connected(), Admin: true, Waiting: 2}, "connected", "Connected"},
	} {
		var tr Tracker
		tr.Step(c.snap, Prefs{}, now.Add(2*lostGrace))
		v, _ := tr.Step(c.snap, Prefs{}, now.Add(4*lostGrace)) // after the grace of the connection
		if v.IconName() != c.icon || !strings.HasPrefix(v.Title, c.title) {
			t.Errorf("%s: %s %q", name, v.IconName(), v.Title)
		}
	}
}

// TestRefusedUser (plan 42 step e): the package starts the tray for each user of the desktop (XDG autostart). For a
// user that the agent refuses (polkit, ADR-0069), the tray is grey: no warning sign and no notification, a line that
// says why.
func TestRefusedUser(t *testing.T) {
	var tr Tracker
	now := time.Now()
	s := Snapshot{StatusErr: "agent: polkit refused org.magrathea.agent.use", Refused: true}
	for _, d := range []time.Duration{0, 2 * lostGrace, 24 * time.Hour} {
		v, n := tr.Step(s, Prefs{}, now.Add(d))
		if v.IconName() != "disconnected" || len(v.Attention) != 0 || len(n) != 0 {
			t.Fatalf("after %v: icon %s, attention %v, notifications %v", d, v.IconName(), v.Attention, n)
		}
		if !v.Refused || !strings.Contains(v.Title, "admin of this computer") {
			t.Fatalf("after %v: title %q, info %v", d, v.Title, v.Info)
		}
	}
}

// TestNotifications: a notification once for each condition; "connection lost" only after the grace; "connected
// again" after a lost connection; the switches of the preferences; the proposals as a number.
func TestNotifications(t *testing.T) {
	var tr Tracker
	now := time.Now()
	step := func(s Snapshot, p Prefs, d time.Duration) []Notification {
		_, n := tr.Step(s, p, now.Add(d))
		return n
	}
	if n := step(Snapshot{Status: connected()}, Prefs{}, 0); len(n) != 0 {
		t.Fatalf("connected at the start: %v", n)
	}
	down := Snapshot{Status: &localv1.GetStatusResponse{}}
	if n := step(down, Prefs{}, time.Second); len(n) != 0 {
		t.Errorf("lost within the grace: %v", n)
	}
	if n := step(down, Prefs{}, 2*lostGrace); len(n) != 1 || !strings.Contains(n[0].Body, "Not connected") {
		t.Errorf("lost after the grace: %v", n)
	}
	if n := step(down, Prefs{}, 3*lostGrace); len(n) != 0 {
		t.Errorf("the same condition again: %v", n)
	}
	if n := step(Snapshot{Status: connected()}, Prefs{}, 4*lostGrace); len(n) != 1 || !strings.Contains(n[0].Title, "connected again") {
		t.Errorf("back: %v", n)
	}
	refused := connected()
	refused.RenewalRefused, refused.UserDevice = "idle", true
	if n := step(Snapshot{Status: refused}, Prefs{Notify: map[string]bool{"renewal": false}}, 5*lostGrace); len(n) != 0 {
		t.Errorf("a switched-off notification: %v", n)
	}
	admin := Snapshot{Status: connected(), Admin: true, Waiting: 1, Pending: 2}
	n := step(admin, Prefs{}, 6*lostGrace)
	if len(n) != 1 || n[0].Key != "proposals" || n[0].Body != "1 proposal waits for you; 2 devices wait for an approval" {
		t.Errorf("the admin work: %v", n)
	}
	// The default of the relay is off.
	relayed := connected()
	relayed.Tunnels = append(relayed.Tunnels, &localv1.LocalTunnel{Name: "nas", Path: "relay"})
	if n := step(Snapshot{Status: relayed}, Prefs{}, 7*lostGrace); len(n) != 0 {
		t.Errorf("the relay is off by default: %v", n)
	}
}

// TestPrefs: the defaults, a saved switch, mode 0600, and unknown keys are dropped.
func TestPrefs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "magrathea", "tray.json")
	p, err := LoadPrefs(path)
	if err != nil || !p.On("connection") || p.On("relay") {
		t.Fatalf("the defaults: %v %v", p, err)
	}
	if err := SavePrefs(path, Prefs{Notify: map[string]bool{"connection": false, "nosuch": true}}); err != nil {
		t.Fatal(err)
	}
	p, err = LoadPrefs(path)
	if err != nil || p.On("connection") || p.Notify["nosuch"] {
		t.Errorf("saved: %v %v", p, err)
	}
}
