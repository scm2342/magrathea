package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// fakeOnboard records the answers.
type fakeOnboard struct{ answers []string }

func (f *fakeOnboard) Start(context.Context, *localv1.StartOnboardRequest) (string, error) {
	return "s1", nil
}
func (f *fakeOnboard) Watch(context.Context, string, uint64) (*localv1.WatchOnboardResponse, error) {
	return nil, errors.New("not used")
}
func (f *fakeOnboard) Answer(_ context.Context, _ string, _ uint64, a string) error {
	f.answers = append(f.answers, a)
	return nil
}
func (f *fakeOnboard) Cancel(context.Context, string) error { return nil }

// run executes the command of an update (the answers go to the fake backend).
func obRun(t *testing.T, m *onboardModel, cmd tea.Cmd) {
	t.Helper()
	if cmd == nil {
		return
	}
	if msg := cmd(); msg != nil {
		if _, ok := msg.(onboardAnswered); ok {
			m.Update(msg)
		}
	}
}

func obKeys(t *testing.T, m *onboardModel, s string) {
	t.Helper()
	for _, r := range s {
		_, cmd := m.Update(keyMsg(string(r)))
		obRun(t, m, cmd)
	}
}

func obEnter(t *testing.T, m *onboardModel) {
	t.Helper()
	_, cmd := m.Update(keyMsg("enter"))
	obRun(t, m, cmd)
}

// TestOnboardWizard (plan 40 step b): the questions of the agent, a join file of the user (the TUI reads it), a choice
// with the arrow keys, the confirmation with the fingerprint, the notice with the code, the result.
func TestOnboardWizard(t *testing.T) {
	f := &fakeOnboard{}
	m := newOnboardModel(context.Background(), f, OnboardOptions{ReadFile: func(name string) ([]byte, error) {
		if name == "/home/u/x.mgjoin" {
			return []byte("MGJ1:FILE\n"), nil
		}
		return nil, errors.New("no file")
	}})
	m.Update(onboardStarted{session: "s1"})
	ask := func(q *localv1.OnboardQuestion, seq uint64) {
		m.Update(onboardWatched{r: &localv1.WatchOnboardResponse{Seq: seq, Question: q}})
	}
	ask(&localv1.OnboardQuestion{Id: 1, Step: "input", Text: "What did you get?"}, 1)
	obKeys(t, m, "/home/u/nofile.mgjoin")
	obEnter(t, m)
	if len(f.answers) != 0 || !strings.Contains(m.view(), "the join file") {
		t.Fatalf("an unreadable file: %v\n%s", f.answers, m.view())
	}
	m.input.SetValue("")
	m.Update(tea.PasteMsg{Content: "/home/u/x.mgjoin"}) // a pasted path
	obEnter(t, m)
	ask(&localv1.OnboardQuestion{Id: 2, Step: "method", Text: "How?", Default: "oidc",
		Choices: []*localv1.OnboardChoice{{Value: "oidc", Label: "Log in"}, {Value: "request", Label: "Ask"}}}, 2)
	m.Update(keyMsg("down"))
	obEnter(t, m)
	ask(&localv1.OnboardQuestion{Id: 3, Step: "confirm", Text: "Join this network?", Detail: []string{"Fingerprint:  abcd"},
		Default: "no", Choices: []*localv1.OnboardChoice{{Value: "yes", Label: "Join"}, {Value: "no", Label: "Cancel"}}}, 3)
	if v := m.view(); !strings.Contains(v, "Fingerprint:  abcd") || !strings.Contains(v, "▸ Cancel") {
		t.Errorf("the confirmation (the default is Cancel):\n%s", v)
	}
	m.Update(keyMsg("up"))
	obEnter(t, m)
	if want := []string{"MGJ1:FILE", "request", "yes"}; strings.Join(f.answers, "|") != strings.Join(want, "|") {
		t.Errorf("the answers: %v, want %v", f.answers, want)
	}
	m.Update(onboardWatched{r: &localv1.WatchOnboardResponse{Seq: 5, Notices: []*localv1.OnboardNotice{{Seq: 4,
		Text: "Tell the code.", Code: "1234"}}, Done: true, State: "requested"}})
	if v := m.view(); !strings.Contains(v, "Code: ") || !strings.Contains(v, "1234") || !strings.Contains(v, "Done.") {
		t.Errorf("the result:\n%s", v)
	}
}

// TestInvitationKey (plan 40 §3.5): the key i shows the invitation without a token with its QR code; not a secret.
func TestInvitationKey(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true},
		password: "a long password", code: "123456"}
	m := start(t, f)
	keys(t, m, "i")
	wantScreen(t, m, "The invitations need a login.")
	keys(t, m, "a")
	keys(t, m, f.password, "enter", f.code, "enter")
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 60})
	keys(t, m, "i")
	wantScreen(t, m, "Invitation", "not a secret", "https://join.example.org/n/home/j", "█",
		"0011 2233 4455 6677 8899 aabb ccdd eeff") // plan 67 B11 (DOCS-FLOWS-02): the fingerprint to give with it
	keys(t, m, "esc")
	dontWantScreen(t, m, "not a secret")
}

// failStart is an onboarding backend whose Start fails (for example polkit refuses).
type failStart struct{ fakeOnboard }

func (failStart) Start(context.Context, *localv1.StartOnboardRequest) (string, error) {
	return "", errors.New("polkit: not authorized")
}

// TestOnboardStartError: an error of Start is the error of the wizard, not "the join was stopped"; esc stops it.
// The end shows the name and the state of the device.
func TestOnboardStartError(t *testing.T) {
	m := newOnboardModel(context.Background(), &failStart{}, OnboardOptions{})
	m.Update(m.start()())
	if _, err := m.outcome(); err == nil || !strings.Contains(err.Error(), "polkit: not authorized") {
		t.Fatalf("the error of Start: %v", err)
	}

	m = newOnboardModel(context.Background(), &fakeOnboard{}, OnboardOptions{})
	m.Update(onboardStarted{session: "s1"})
	m.Update(onboardWatched{err: errors.New("watch: timeout")})
	m.Update(keyMsg("esc"))
	if _, err := m.outcome(); err == nil || err.Error() != "the join was stopped" {
		t.Fatalf("esc: %v", err)
	}

	m = newOnboardModel(context.Background(), &fakeOnboard{}, OnboardOptions{})
	m.Update(onboardStarted{session: "s1"})
	m.Update(onboardWatched{r: &localv1.WatchOnboardResponse{Seq: 2, Done: true, Name: "laptop", State: "pending"}})
	if v := m.view(); !strings.Contains(v, "Joined as laptop (state pending).") ||
		!strings.Contains(v, "An admin must approve the device.") {
		t.Errorf("the result:\n%s", v)
	}
	if r, err := m.outcome(); err != nil || r.GetName() != "laptop" {
		t.Errorf("the outcome: %v %v", r, err)
	}
}
