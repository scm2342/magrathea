package runstate

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestState (S-430, SR-2026-12-18): the state of a process from the file of its supervisor: no file or an old file
// (the unit does not run), the reason of the supervisor, a process that runs, one that stops again and again, a start
// that fails, and a process that runs again for a minute.
func TestState(t *testing.T) {
	dir := t.TempDir()
	now := time.UnixMilli(1_800_000_000_000)
	check := func(id, want, reason string) {
		t.Helper()
		st, r := State(dir, "magrathea-wgbridge", id, now)
		if st != want || !strings.Contains(r, reason) {
			t.Errorf("%s: %s %q, want %s %q", id, st, r, want, reason)
		}
	}
	check("a", Stopped, "magrathea-wgbridge does not run")

	tr := &Tracker{Dir: dir}
	tr.Started("a", now.Add(-time.Hour))
	tr.Started("b", now.Add(-10*time.Second))
	tr.Exited("b", 1, now.Add(-5*time.Second))
	tr.Failed("c", errors.New("no key"), now)
	if err := tr.Flush(now); err != nil {
		t.Fatal(err)
	}
	check("a", Runs, "")
	check("b", Fails, "exit code 1")
	check("c", Fails, "no key")
	check("d", Starts, "")
	// A restart after a failure: it does not run for a minute yet.
	tr.Started("b", now.Add(-time.Second))
	if err := tr.Flush(now); err != nil {
		t.Fatal(err)
	}
	check("b", Fails, "exit code 1")
	now = now.Add(2 * Stable)
	if err := tr.Flush(now); err != nil {
		t.Fatal(err)
	}
	check("b", Runs, "")

	tr.SetReason("the device is disconnected")
	if err := tr.Flush(now); err != nil {
		t.Fatal(err)
	}
	check("a", Stopped, "disconnected")

	// The supervisor stopped: its file gets old.
	now = now.Add(2 * Fresh)
	check("a", Stopped, "status is old")
}

// TestTrackerWrites: the tracker writes a change at once, and the same content again only after WriteEvery.
func TestTrackerWrites(t *testing.T) {
	dir := t.TempDir()
	now := time.UnixMilli(1_800_000_000_000)
	tr := &Tracker{Dir: dir}
	tr.Started("a", now)
	if err := tr.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err := tr.Flush(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if f, err := Read(dir); err != nil || f.TimeMs != now.UnixMilli() {
		t.Fatalf("no change: %v %v", f, err)
	}
	if err := tr.Flush(now.Add(WriteEvery)); err != nil {
		t.Fatal(err)
	}
	if f, err := Read(dir); err != nil || f.TimeMs != now.Add(WriteEvery).UnixMilli() {
		t.Fatalf("after WriteEvery: %v %v", f, err)
	}
	tr.Gone("a")
	if err := tr.Flush(now.Add(WriteEvery + time.Second)); err != nil {
		t.Fatal(err)
	}
	if f, err := Read(dir); err != nil || len(f.Units) != 0 {
		t.Fatalf("after Gone: %v %v", f, err)
	}
}
