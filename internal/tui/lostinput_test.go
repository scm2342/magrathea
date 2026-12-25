package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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

// TestLongNoticesWrap (plan 67 B12, TUI-03): the notices of This device and a long status line wrap; the next step
// at their end stays on the screen.
func TestLongNoticesWrap(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, docsWaiting: 1, docsRestricted: true,
		forgot: &localv1.ForgetResponse{Deleted: true, Revoked: true, JoinFile: "/var/lib/magrathea/home.mgjoin",
			HostRulesStay: true}}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 30})
	wantText(t, m, "until you accept: 1 document (magrathea consent list)")
	keys(t, m, "F", "h", "ome", "enter")
	wantText(t, m, "Revoked: the device left the network.", "delete the join file /var/lib/magrathea/home.mgjoin.",
		`run "sudo magrathea gateway release", or restart the computer.`)
	for i, l := range strings.Split(screen(m), "\n") {
		if w := len([]rune(l)); w > 80 {
			t.Errorf("line %d has %d columns: %q", i, w, l)
		}
	}
}
