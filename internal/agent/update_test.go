package agent

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

// TestNoteUpdate (question 174): a refusal "update necessary" of the server nodes goes into agent.json (magrathea
// status reads it); another error keeps it; a renewal clears it.
func TestNoteUpdate(t *testing.T) {
	dir := t.TempDir()
	// The log goes into the output of the test: a failed save of agent.json shows its error.
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	a := &Agent{opt: Options{Dir: dir}, state: &State{DeviceID: "dev_1"}, log: log}
	saved := func() string {
		t.Helper()
		var st State
		b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
		return st.UpdateRefused
	}
	a.noteUpdate(connect.NewError(connect.CodeFailedPrecondition,
		errors.New("update necessary: this agent lacks device/x; install the new release of Magrathea")))
	if r := saved(); !strings.HasPrefix(r, "update necessary: this agent lacks device/x") {
		t.Fatalf("after the refusal: %q", r)
	}
	a.noteUpdate(connect.NewError(connect.CodeUnavailable, errors.New("no node")))
	if r := saved(); r == "" {
		t.Error("another error cleared the refusal")
	}
	a.noteUpdate(nil)
	if r := saved(); r != "" {
		t.Errorf("after a renewal: %q", r)
	}
}

// TestNoteIdle (release 0.28, plan 35): a refusal of the idle limit or the confirmation limit goes into agent.json (the
// status shows it); another error keeps it; a renewal clears it.
func TestNoteIdle(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(t.Output(), nil)) // a failed save of agent.json shows its error
	a := &Agent{opt: Options{Dir: dir}, state: &State{DeviceID: "dev_1", UserDevice: true}, log: log}
	saved := func() State {
		t.Helper()
		var st State
		b, err := os.ReadFile(filepath.Join(dir, "agent.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	reason := "idle: no renewal for longer than 30 days; the owner must log in on this device"
	a.noteUpdate(connect.NewError(connect.CodeFailedPrecondition, errors.New(reason)))
	if st := saved(); st.RenewalRefused != reason || st.UpdateRefused != "" || !st.UserDevice {
		t.Fatalf("after the refusal: %+v", st)
	}
	a.noteUpdate(connect.NewError(connect.CodeUnavailable, errors.New("no node")))
	if saved().RenewalRefused == "" {
		t.Error("another error cleared the refusal")
	}
	a.noteUpdate(nil)
	if r := saved().RenewalRefused; r != "" {
		t.Errorf("after a renewal: %q", r)
	}
}
