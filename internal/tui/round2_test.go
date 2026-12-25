package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The tests of plan 67 §7 step h for the TUI (B9, B15, B23, B25; the targets R2, R6 and R8).

// stagedHash is the hash of the change set that fakePending.Stage signs.
var stagedHash = sha256.Sum256([]byte("the signed change set"))

// Stage signs the change set before the step-up for its hash (question 141), as admin.Prepared.Begin.
func (p fakePending) Stage(context.Context) (Staged, error) {
	p.f.staged++
	return fakeStaged(p), nil
}

type fakeStaged struct{ f *fake }

func (s fakeStaged) ChangeSetHash() []byte { return stagedHash[:] }

// Submit refuses the change set without the step-up for its hash when the network has the step-up for each change.
func (s fakeStaged) Submit(ctx context.Context, _ *raftv1.PasskeyAssertion) (uint64, error) {
	if s.f.who.GetStepUpEachChange() && !bytes.Equal(s.f.stepUpFor, stagedHash[:]) {
		return 0, errors.New("the change set needs a step-up for it")
	}
	return fakePending(s).Submit(ctx)
}

// TestStepUpEachChange (B15, TUI-08, question 582): with the step-up for each change, y signs the change set, asks
// for the step-up for its hash, and then submits it, as the CLI does. Esc in the step-up sends nothing.
func TestStepUpEachChange(t *testing.T) {
	f := adminFake(t)
	f.who.StepUpEachChange = true
	m := loggedIn(t, f)
	keys(t, m, "2", "a")
	wantScreen(t, m, "Approve device new-phone", "asks for the step-up for this change")
	keys(t, m, "y")
	wantScreen(t, m, "Step-up for bob", "this change needs a step-up for it", "Password:")
	dontWantScreen(t, m, "make this change in magrathea gui or the CLI")
	keys(t, m, "esc")
	if f.submits != 0 {
		t.Fatalf("%d submits after esc in the step-up", f.submits)
	}
	keys(t, m, "y", f.password, "enter", f.code, "enter")
	wantScreen(t, m, "Approve device new-phone: applied, revision 8.")
	if f.submits != 1 || f.stepUps != 1 || !bytes.Equal(f.stepUpFor, stagedHash[:]) {
		t.Fatalf("%d submits, %d step-ups, step-up for %x", f.submits, f.stepUps, f.stepUpFor)
	}
}

// TestStepUpEachChangeAddDevice (B15): "add device" can not make the step-up for its token; y names the command
// palette before it signs anything.
func TestStepUpEachChangeAddDevice(t *testing.T) {
	f := adminFake(t)
	f.who.StepUpEachChange = true
	m := loggedIn(t, f)
	keys(t, m, "a", "y")
	wantScreen(t, m, "this change needs a step-up for it", ": admin token create")
	if f.submits != 0 {
		t.Fatalf("%d submits", f.submits)
	}
}

// TestBusyNoTypeAhead (B9, TUI-12, R2): while the server node makes the review, the status line shows the progress
// at once, and the keys typed in this time do not reach the review (y would apply the change).
func TestBusyNoTypeAhead(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2", "j")
	f.prepBlock = make(chan struct{})
	_, cmd := m.Update(keyMsg("R"))
	wantScreen(t, m, "… Asking a server node for the review · esc: stop")
	for _, k := range []string{"y", "j", "n", "y"} {
		if _, c := m.Update(keyMsg(k)); c != nil {
			t.Fatalf("the key %s started a command while the review loads", k)
		}
	}
	close(f.prepBlock)
	for _, msg := range runCmd(cmd) {
		run(t, m, msg)
	}
	wantScreen(t, m, "Revoke device laptop", "Apply this change?")
	if f.submits != 0 {
		t.Fatalf("%d submits: a key typed during the wait applied the change", f.submits)
	}
}

// TestBusyStop (B9): esc stops the wait for a review; the late result is dropped, and nothing changes.
func TestBusyStop(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	keys(t, m, "2", "j")
	f.prepBlock = make(chan struct{})
	_, cmd := m.Update(keyMsg("R"))
	run(t, m, keyMsg("esc"))
	wantScreen(t, m, "Stopped: Asking a server node for the review.")
	for _, msg := range runCmd(cmd) { // the context of the stopped action ends the wait
		run(t, m, msg)
	}
	dontWantScreen(t, m, "Revoke device laptop", "error")
	keys(t, m, "j") // the keys work again
	if m.busy != nil || m.rev != nil {
		t.Fatalf("busy %v, review %v", m.busy, m.rev)
	}
}

// TestExitChoice (B23, TUI-18): e opens the list of the choices; only enter applies the selected one, so the traffic
// does not pass each exit node on the way. esc changes nothing.
func TestExitChoice(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, exit: &localv1.LocalExit{Mode: "default-on",
		ExitNodes: []string{"eu-1", "us-1", "ap-1"}, Active: "eu-1"}}
	m := start(t, f)
	wantScreen(t, m, "e select the exit node")
	keys(t, m, "e")
	wantScreen(t, m, "Select the exit node of this device", "default", "eu-1", "us-1", "ap-1", "off",
		"enter: select · esc: cancel")
	keys(t, m, "j", "j")
	if sel := f.exit.GetSelection(); sel != "" {
		t.Fatalf("a move applied the exit node %q", sel)
	}
	keys(t, m, "esc")
	wantScreen(t, m, "Exit node: nothing changed.")
	keys(t, m, "e", "j", "j", "enter")
	if sel := f.exit.GetSelection(); sel != "us-1" {
		t.Fatalf("selection %q, want us-1", sel)
	}
	wantScreen(t, m, "Exit node selection: us-1")
	// required: no off in the list.
	f.exit = &localv1.LocalExit{Mode: "required", ExitNodes: []string{"eu-1"}, Active: "eu-1", KillSwitch: true}
	keys(t, m, "r", "e")
	dontWantScreen(t, m, "  off")
	keys(t, m, "esc")
}

// TestDisconnectAsks (B23, TUI-18): C asks before a disconnect and names the effect; a connect does not ask.
func TestDisconnectAsks(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, permitted: true}
	m := start(t, f)
	keys(t, m, "C")
	wantScreen(t, m, "Disconnect this device?", "also after a reboot", "through the overlay", "y: yes · n: no")
	keys(t, m, "n")
	if slices.Contains(f.calls, "set-connected false") {
		t.Fatalf("n disconnected: %v", f.calls)
	}
	keys(t, m, "C", "y")
	wantScreen(t, m, "Disconnected: Nebula stopped")
	keys(t, m, "C")
	wantScreen(t, m, "Connected: the agent renews")
}

// TestTokenScreenSecret (B23, TUI-21): the token screen says that the text is a secret; q and enter do not close
// it; esc closes it only after a second esc when no join file was written.
func TestTokenScreenSecret(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	run(t, m, tea.WindowSizeMsg{Width: 120, Height: 60})
	keys(t, m, "a", "y")
	wantScreen(t, m, "secret", "shown only now")
	keys(t, m, "q", "enter")
	wantScreen(t, m, joinText[:60])
	keys(t, m, "esc")
	wantScreen(t, m, joinText[:60], "esc again: close")
	keys(t, m, "esc")
	wantScreen(t, m, "Token created.", "1 This device")
}

// TestCriticalTypedName (B23, question 581): a critical change without a second approver and without a step-up
// question needs the name of the object typed; a step-up question replaces it.
func TestCriticalTypedName(t *testing.T) {
	f := adminFake(t)
	f.risk = apiv1.RiskClass_RISK_CLASS_CRITICAL
	m := loggedIn(t, f)
	keys(t, m, "2", "j", "R")
	wantScreen(t, m, "Revoke device laptop", "Review: risk critical")
	keys(t, m, "y")
	wantScreen(t, m, "Type the name laptop to apply this critical change")
	keys(t, m, "lap", "enter")
	wantScreen(t, m, "The name does not match")
	if f.submits != 0 {
		t.Fatalf("%d submits with a wrong name", f.submits)
	}
	keys(t, m, "top", "enter")
	wantScreen(t, m, "Revoke device laptop: applied")
	// The step-up question replaces the typed name.
	f.session.StepUpUntilMs = 0
	keys(t, m, "R", "y")
	wantScreen(t, m, "Step-up for bob")
	dontWantScreen(t, m, "Type the name")
	// A second approver (four-eyes) replaces it too.
	keys(t, m, "esc", "n")
	f.session.StepUpUntilMs = now.Add(10 * time.Minute).UnixMilli()
	f.critApprovers = 1
	keys(t, m, "R", "y")
	dontWantScreen(t, m, "Type the name")
}
