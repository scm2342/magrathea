package tui

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"

	tea "charm.land/bubbletea/v2"
)

// TestScrollClamp (TUI-05, plan 67 B14): G scrolls a text view to its last page, not past the end; k then scrolls
// back at once.
func TestScrollClamp(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 10})
	goTab(t, m, tabDevice)
	n := len(m.deviceView())
	if n <= m.bodyHeight() {
		t.Fatalf("the view has only %d lines; the test needs more than %d", n, m.bodyHeight())
	}
	keys(t, m, "G")
	if want := n - m.bodyHeight(); m.scroll[tabDevice] != want {
		t.Fatalf("after G: scroll %d, want %d", m.scroll[tabDevice], want)
	}
	keys(t, m, "j", "k")
	if want := n - m.bodyHeight() - 1; m.scroll[tabDevice] != want {
		t.Fatalf("after G, j, k: scroll %d, want %d", m.scroll[tabDevice], want)
	}
}

// TestDetailsKeys (TUI-06, plan 67 B14): the keys of a row also work in its details view; q in the details goes back
// and does not quit (TUI-16).
func TestDetailsKeys(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	keys(t, m, "esc") // the login form
	m.o.Commands = []Command{{Path: "settings set", Area: "settings", Words: []string{"settings", "set"}}}
	goTab(t, m, tabSettings)
	keys(t, m, "enter")
	if !m.details {
		t.Fatal("no details view")
	}
	keys(t, m, "e")
	wantScreen(t, m, "magrathea settings set", "Arguments: dns.mode")
	keys(t, m, "esc")
	if !m.details {
		t.Fatal("esc of the form closed the details view")
	}
	_, cmd := m.Update(keyMsg("q"))
	if cmd != nil {
		if _, quit := cmd().(tea.QuitMsg); quit {
			t.Fatal("q in the details view quits the TUI")
		}
	}
	if m.details {
		t.Fatal("q in the details view did not go back")
	}
}

// TestKeysOfQuestion583 (TUI-13, TUI-14, plan 67 B14): u resets a setting (x is reject in each view), o opens the logs
// in Monitor (l is the next view in each view).
func TestKeysOfQuestion583(t *testing.T) {
	f := adminFake(t)
	m := start(t, f)
	keys(t, m, "esc")
	m.o.Commands = []Command{{Path: "settings reset", Area: "settings", Words: []string{"settings", "reset"}}}
	goTab(t, m, tabSettings)
	keys(t, m, "x")
	dontWantScreen(t, m, "magrathea settings reset")
	keys(t, m, "u")
	wantScreen(t, m, "magrathea settings reset")

	m = loggedIn(t, adminFake(t))
	goTab(t, m, tabMonitor)
	wantScreen(t, m, "o logs")
	keys(t, m, "o")
	wantScreen(t, m, "recent logs")
	keys(t, m, "esc", "l")
	if m.active == tabMonitor {
		t.Fatal("l in Monitor did not select the next view")
	}
}

// TestHelpKeys (TUI-13, TUI-15, plan 67 B14): the help has all keys of the views and each value of the state filter.
func TestHelpKeys(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	run(t, m, tea.WindowSizeMsg{Width: 200, Height: 200})
	keys(t, m, "?")
	wantScreen(t, m, "h/l, left/right", "ctrl+u/ctrl+d", "home/end", "current", "waiting", "revoked", "service",
		"e / u", "o / t")
}

// TestEmptyStateFilter (TUI-22, plan 67 B14): a state filter without a match names the filter and the key.
func TestEmptyStateFilter(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	goTab(t, m, tabDevices)
	m.data.devices = []*apiv1.Device{{Id: "dev_1", Name: "laptop", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE}}
	m.data.services = nil
	for stateCycle[m.state] != "revoked" {
		keys(t, m, "s")
	}
	if len(m.rows()) != 0 {
		t.Fatalf("%d rows", len(m.rows()))
	}
	wantScreen(t, m, "No device in the state revoked (s: the next state).")
}

// TestWaitingNotice (DOCS-FLOWS-01, plan 67 B11): This device shows the notice of a waiting device with its
// verification code.
func TestWaitingNotice(t *testing.T) {
	f := adminFake(t)
	f.devState, f.devCode = "pending", "ABCD-EFGH"
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 200, Height: 60})
	goTab(t, m, tabDevice)
	wantScreen(t, m, "This device waits for the approval of your admin. Tell your admin the verification code "+
		"ABCD-EFGH.")
}

// TestPreviewNextStep (TUI-17, plan 67 B11): the preview of a device in the filter "waiting" without the key a names
// the next step.
func TestPreviewNextStep(t *testing.T) {
	m := loggedIn(t, adminFake(t))
	oidc := &apiv1.Device{Id: "dev_9", Name: "tablet", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE, OidcUnconfirmed: true}
	req := &apiv1.Device{Id: "dev_8", Name: "phone", State: apiv1.DeviceState_DEVICE_STATE_REQUESTED}
	if got := strings.Join(m.devicePreview(oidc)(), "\n"); !strings.Contains(got, "admin device confirm-oidc tablet") {
		t.Errorf("OIDC preview:\n%s", got)
	}
	if got := strings.Join(m.devicePreview(req)(), "\n"); !strings.Contains(got, "admin access approve") {
		t.Errorf("request preview:\n%s", got)
	}
}
