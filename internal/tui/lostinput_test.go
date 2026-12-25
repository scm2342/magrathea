package tui

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// wantText is wantScreen for a text that can wrap: it compares the words of the screen, not its lines.
func wantText(t *testing.T, m *model, parts ...string) {
	t.Helper()
	s := strings.Join(strings.Fields(screen(m)), " ")
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("screen without %q:\n%s", p, screen(m))
		}
	}
}

// TestActionErrorStays (plan 67 B12, TUI-02): the error of an action stays after the automatic refresh; the next
// action or r clears it.
func TestActionErrorStays(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	keys(t, m, "C")
	wantScreen(t, m, "This device is always on")
	run(t, m, tickMsg{})
	wantScreen(t, m, "This device is always on")
	keys(t, m, "T") // the next action replaces it
	dontWantScreen(t, m, "This device is always on")
	wantScreen(t, m, "Closed: ")
	keys(t, m, "C", "r")
	dontWantScreen(t, m, "This device is always on")
}
