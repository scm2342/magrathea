package agent

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/nebulalog"
)

// TestDebugLogsNebula (question 535): the scope logs has the lines of the agent and, after them, the lines of
// magrathea nebula from its runtime folder (with the time of its last write), both filtered by the level.
func TestDebugLogsNebula(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	a := newAgent(dir, func() time.Time { return now })
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{UntilMs: now.Add(time.Hour).UnixMilli(), Scopes: []string{"logs"}}}
	a.log.Warn("an agent warning")
	q := &apiv1.DebugQueryInfo{Id: "dq_1", Scope: "logs", Level: "warn"}
	b, err := a.debugData(t.Context(), q)
	if err != nil || !strings.Contains(string(b), "an agent warning") || strings.Contains(string(b), "magrathea nebula") {
		t.Fatalf("without a file: %q %v", b, err)
	}
	lines := "time=1 level=INFO msg=\"Handshake message received\"\ntime=2 level=ERROR msg=\"Failed to send handshake message\"\n"
	if err := os.WriteFile(filepath.Join(dir, nebulalog.FileName), []byte(lines), 0o640); err != nil {
		t.Fatal(err)
	}
	b, err = a.debugData(t.Context(), q)
	got := string(b)
	i, j := strings.Index(got, "an agent warning"), strings.Index(got, "Failed to send handshake message")
	if err != nil || i < 0 || j < i || !strings.Contains(got, "# The log of magrathea nebula") ||
		strings.Contains(got, "Handshake message received") {
		t.Fatalf("with the file: %q %v", got, err)
	}
}

// TestLogRingOfThePlatform (question 535): a platform (Android) gives its ring; the agent writes into it and answers
// the scope logs from it, so the lines of the core and of Nebula of the platform are there too.
func TestLogRingOfThePlatform(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	dir := t.TempDir()
	ring := NewLogRing()
	log := slog.New(ring.Handler(slog.DiscardHandler))
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: log, LogRing: ring, DeadMan: -1,
		Now: func() time.Time { return now }})
	a.state = &State{DeviceID: "dev_1", Debug: DebugState{UntilMs: now.Add(time.Hour).UnixMilli(), Scopes: []string{"logs"}}}
	log.Warn("a line of nebula in the core")
	a.log.Warn("a line of the agent")
	b, err := a.debugData(t.Context(), &apiv1.DebugQueryInfo{Id: "dq_1", Scope: "logs"})
	if err != nil || strings.Count(string(b), "a line of") != 2 {
		t.Fatalf("%q %v", b, err)
	}
	if got := ring.Text(slog.LevelInfo, 1<<20); strings.Count(got, "a line of") != 2 {
		t.Fatalf("text %q", got)
	}
}
