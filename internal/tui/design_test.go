package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// TestReviewScroll (design option A): a long review scrolls with j/k; the question stays visible at the bottom, and a
// line tells that there is more. Each effect line can be read before the approval.
func TestReviewScroll(t *testing.T) {
	f := adminFake(t)
	var diff []string
	for i := range 40 {
		diff = append(diff, fmt.Sprintf("+ effect line %02d", i))
	}
	f.changes[0].Effects.ReachabilityDiff = diff
	f.changes[0].Effects.Warnings = []string{"a grant on 10 or more hosts: risk high"}
	m := loggedIn(t, f)
	keys(t, m, "8", "a")
	wantScreen(t, m, "Approve change set chg_A", "▲ HIGH  Review: risk high", "EFFECTS", "+ effect line 00",
		"↓ more below (j/k scroll)", "Approve this change set? y yes · n no")
	dontWantScreen(t, m, "+ effect line 39", "WARNINGS")
	for range 60 {
		keys(t, m, "j")
	}
	wantScreen(t, m, "+ effect line 39", "WARNINGS", "! a grant on 10 or more hosts", "OPERATIONS", "APPROVALS",
		"↑ more above", "Approve this change set? y yes · n no")
	dontWantScreen(t, m, "+ effect line 00")
	keys(t, m, "k")
	if f.decided != nil {
		t.Fatalf("decided without y: %v", f.decided)
	}
	keys(t, m, "y")
	wantScreen(t, m, "Approve change set chg_A: applied, revision 9.")
}

// TestNarrowTerminal: at 80×24 each screen fits (no line is longer than the terminal), the inactive tabs show only
// their numbers, and the session and the step-up stay in the header.
func TestNarrowTerminal(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	check := func(what string) {
		t.Helper()
		for i, l := range strings.Split(m.View(), "\n") {
			if w := lipgloss.Width(l); w > 80 {
				t.Fatalf("%s: line %d has %d columns:\n%s", what, i, w, screen(m))
			}
		}
	}
	for _, k := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"} {
		keys(t, m, k)
		check("view " + k)
	}
	wantScreen(t, m, "session 12h0m · step-up 10m", "9 Features", "8 ●1")
	keys(t, m, "8", "a")
	check("review")
	wantScreen(t, m, "Approve this change set?")
	f.session.StepUpUntilMs = 0
	keys(t, m, "n", "r", "x", "y")
	check("step-up")
	wantScreen(t, m, "Step-up for bob", "nothing is sent before the step-up")
}

// TestTablePreview: the lists have the preview box of the selected row (not the JSON); enter shows all fields.
func TestTablePreview(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2")
	wantScreen(t, m, "› new-phone", "new-phone · details (enter: all fields)",
		"Compare the verification code with the code on the device:   4711", "a approve (review, then step-up)")
	dontWantScreen(t, m, `"verificationCode"`)
	keys(t, m, "enter")
	wantScreen(t, m, `"verificationCode":`, `"owner":`) // one field on each line
	dontWantScreen(t, m, `\x0a`)
	keys(t, m, "esc", "8")
	wantScreen(t, m, "chg_A · preview (enter: the full review)", "▲ HIGH  Review: risk high", "EFFECTS",
		"- laptop.carol -> server port 22", "APPROVALS  alice approve")
}

// TestReviewSecondOwner (plan 44 §3.2): a change with the owner rule shows that it needs a second owner.
func TestReviewSecondOwner(t *testing.T) {
	f := adminFake(t)
	f.changes[0].Effects.SecondOwner = true
	m := loggedIn(t, f)
	keys(t, m, "8", "a")
	wantScreen(t, m, "needs: step-up + a second owner")
}
