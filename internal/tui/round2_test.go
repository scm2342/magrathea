package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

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
