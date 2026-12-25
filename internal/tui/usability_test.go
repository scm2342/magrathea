package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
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

// TestForgetPromptWraps: at 80 columns the question of "Forget network" is not cut: the instruction what to type is
// on its own line.
func TestForgetPromptWraps(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	keys(t, m, "F")
	wantScreen(t, m, "Routes through this host stop.", "Type the name of the network (home) to continue:")
	keys(t, m, "h", "ome", "enter")
	wantScreen(t, m, "give the text below to an admin", "Type yes to delete:")
}

// TestHelpScrolls: at 80×24 the help fits the width, scrolls with j/k and G, and has the keys of each view; j does
// not close it, esc does. The refresh line tells the real interval.
func TestHelpScrolls(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	keys(t, m, "2", "?")
	wantScreen(t, m, "Devices", "approve", "j/k scroll")
	for i, l := range strings.Split(m.view(), "\n") {
		if w := lipgloss.Width(l); w > 80 {
			t.Fatalf("help line %d has %d columns:\n%s", i, w, screen(m))
		}
	}
	keys(t, m, "j")
	if !m.help {
		t.Fatal("j closed the help")
	}
	var all strings.Builder
	for range 100 {
		all.WriteString(screen(m))
		keys(t, m, "j")
	}
	all.WriteString(screen(m))
	for _, want := range []string{"disconnect this device after a question", "forget the network", "select the exit node",
		"confirm an idle service device", "the groups of a server node", "the users of a group",
		"no automatic refresh", "quit", "the web GUI shows them", "magrathea admin -h"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("the help has no %q:\n%s", want, all.String())
		}
	}
	if strings.Contains(all.String(), "every 5 seconds") {
		t.Error("the help names a fixed interval")
	}
	keys(t, m, "esc")
	if m.help {
		t.Fatal("esc did not close the help")
	}
}

// TestIdpOnlyUser: a user of an IdP without local credentials (or with local credentials refused) is not told to run
// "magrathea credential setup"; the login form offers only the IdP, and enter starts it. "add device" opens it.
func TestIdpOnlyUser(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_dora", Login: "dora", Roles: []string{"admin"},
		IdpAccount: "corp", Idps: []string{"lab", "corp"}, LocalCredentials: "refused"}}
	m := start(t, f)
	wantScreen(t, m, "Log in as dora", "enter: log in with corp")
	dontWantScreen(t, m, "Password:", "recovery code")
	keys(t, m, "esc")
	wantScreen(t, m, "not logged in (L: log in with corp)")
	dontWantScreen(t, m, "credential setup")
	keys(t, m, "2")
	wantScreen(t, m, "Press L to log in with corp")
	keys(t, m, "1", "a")
	dontWantScreen(t, m, "credential setup")
	wantScreen(t, m, "Log in as dora", "enter: log in with corp")
	keys(t, m, "enter")
	if f.logins != 1 || !slices.Contains(f.calls, "begin oidc corp device false") {
		t.Fatalf("logins %d, calls %v", f.logins, f.calls)
	}

	// Local credentials permitted, but the user has none: the same.
	f2 := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_dora", Login: "dora", Roles: []string{"admin"},
		HasCredentials: true, IdpAccount: "corp", Idps: []string{"corp"}, LocalCredentials: "permitted"}}
	m = start(t, f2)
	wantScreen(t, m, "enter: log in with corp")
	dontWantScreen(t, m, "Password:")
}

// TestLoginFormIdpFirst: with an IdP and local credentials, the IdP line is above the password fields, and the
// footer names ctrl+o.
func TestLoginFormIdpFirst(t *testing.T) {
	f := adminFake(t)
	f.who.Idps = []string{"corp"}
	f.who.HasLocalCredentials = true
	m := start(t, f)
	s := screen(m)
	if i, j := strings.Index(s, "ctrl+o: log in with corp"), strings.Index(s, "Password:"); i < 0 || j < 0 || i > j {
		t.Fatalf("the IdP line is not above the fields:\n%s", s)
	}
	if !strings.Contains(lastLine(m), "ctrl+o log in with corp") {
		t.Fatalf("footer %q", lastLine(m))
	}
}

// noAgent is a backend whose agent socket does not answer.
type noAgent struct{ *fake }

func (noAgent) LocalStatus(context.Context) (*localv1.GetStatusResponse, error) {
	return nil, errors.New("dial unix /run/magrathea-agent/agent.sock: connect: no such file or directory")
}

// noUsers is a backend that can not read the users.
type noUsers struct{ *fake }

func (noUsers) Users(context.Context) ([]*apiv1.User, error) {
	return nil, errors.New("permission denied")
}

// TestLoadError: a view whose first load fails shows the error and the next step, not "loading …" forever.
func TestLoadError(t *testing.T) {
	m := start(t, &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}})
	m.b = noAgent{&fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}}}
	m.data.status = nil
	keys(t, m, "r")
	wantScreen(t, m, "Could not load This device: status: dial unix", "r: try again", "Is the agent running")
	dontWantScreen(t, m, "loading …")

	f := adminFake(t)
	m = loggedIn(t, f)
	m.b = noUsers{f}
	keys(t, m, "3")
	wantScreen(t, m, "Could not load Users: users: permission denied", "r: try again")
}

// TestConnectionFirst: the section THIS DEVICE has the connection state, above the certificates; also at 80×24.
func TestConnectionFirst(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, permitted: true}
	m := start(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	wantScreen(t, m, "Connection: ● running, 1 tunnel")
	if s := screen(m); strings.Index(s, "Connection:") > strings.Index(s, "CERTIFICATES") {
		t.Fatalf("the connection is below the certificates:\n%s", s)
	}
	keys(t, m, "C", "y")
	wantScreen(t, m, "Connection: ○ disconnected", "(C: connect)")
}

// TestRecommendationText: the recommendations have no internal references (question numbers, finding IDs).
func TestRecommendationText(t *testing.T) {
	f := adminFake(t)
	f.who.RecommendEachChange, f.who.RecommendPasskeyStepUp = true, true
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 80})
	keys(t, m, "1")
	wantScreen(t, m, "Each owner and admin has a passkey.", "step-up-critical webauthn",
		"This network has two or more owners and admins.", "step-up-each-change on")
	dontWantScreen(t, m, "(question 133)", "(S-03)")
}

// TestActiveTabSign: the active tab has a sign also without colors and attributes (NO_COLOR), in the full and in
// the compact tab bar.
func TestActiveTabSign(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2")
	wantScreen(t, m, "[2 Devices]")
	dontWantScreen(t, m, "[1 This device]")
	run(t, m, tea.WindowSizeMsg{Width: 80, Height: 24})
	wantScreen(t, m, "[2 Devices]")
}
