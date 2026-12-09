package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// lastLine is the last line of the screen (the key chips).
func lastLine(m *model) string {
	lines := strings.Split(screen(m), "\n")
	return lines[len(lines)-1]
}

// TestFooterHelpAndQuit: at 80×24 the footer of each view has "? help" and "q quit"; the view keys that do not fit
// are dropped, not the common keys. The tab bar shows the numbers, so the footer does not.
func TestFooterHelpAndQuit(t *testing.T) {
	f := adminFake(t)
	f.permitted = true
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	for _, k := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "0"} {
		keys(t, m, k)
		last := lastLine(m)
		if !strings.Contains(last, "? help") || !strings.Contains(last, "q quit") {
			t.Fatalf("view %s: the footer has no \"? help\" or \"q quit\": %q", k, last)
		}
		if strings.Contains(last, "0-9 view") || strings.Contains(last, "tab next view") {
			t.Fatalf("view %s: the footer repeats the tab bar: %q", k, last)
		}
	}
	// The Devices keys follow the selected row: an active device can not be approved or rejected.
	keys(t, m, "2")
	wantScreen(t, m, "a approve   x reject")
	keys(t, m, "j")
	if last := lastLine(m); strings.Contains(last, "a approve") || strings.Contains(last, "x reject") ||
		!strings.Contains(last, "R revoke") {
		t.Fatalf("the keys of an active device: %q", last)
	}
}
