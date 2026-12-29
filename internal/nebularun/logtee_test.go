package nebularun

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/nebulalog"
)

// TestLogTee (question 535): the log of Nebula goes to the standard output (the system log) and into the lines for the
// agent in the runtime folder; without a runtime folder only to the standard output.
func TestLogTee(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RUNTIME_DIRECTORY", dir)
	var out bytes.Buffer
	w, tee := logOutput(&out)
	if tee == nil {
		t.Fatal("no tee with a runtime folder")
	}
	newLogger(w).Error("Failed to send handshake message", "vpnAddr", "10.87.0.9")
	if err := tee.Flush(); err != nil {
		t.Fatal(err)
	}
	got, _, err := nebulalog.Tail(filepath.Join(dir, nebulalog.FileName), slog.LevelError, 1<<20)
	if err != nil || !strings.Contains(string(got), "Failed to send handshake message") ||
		!strings.Contains(out.String(), "Failed to send handshake message") {
		t.Fatalf("file %q (%v), stdout %q", got, err, out.String())
	}
	t.Setenv("RUNTIME_DIRECTORY", "")
	if w, tee := logOutput(&out); tee != nil || w != &out {
		t.Fatal("a tee without a runtime folder")
	}
}

// TestStopTee (S-662): the stop of magrathea nebula removes the stream file of a capture; the lines of Nebula do not
// stay in the runtime folder after the stop.
func TestStopTee(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RUNTIME_DIRECTORY", dir)
	var out bytes.Buffer
	w, tee := logOutput(&out)
	if err := tee.SetStream(true, slog.LevelInfo); err != nil {
		t.Fatal(err)
	}
	newLogger(w).Info("a line of the capture")
	stream := filepath.Join(dir, nebulalog.StreamName)
	if _, err := os.Stat(stream); err != nil {
		t.Fatal(err)
	}
	stopTee(tee)
	if _, err := os.Stat(stream); !os.IsNotExist(err) {
		t.Fatalf("the stream file after the stop: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, nebulalog.FileName)); err != nil {
		t.Fatalf("the lines for the debug mode after the stop: %v", err)
	}
	stopTee(nil)
}
