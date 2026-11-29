package agent

import (
	"log/slog"
	"strings"
	"testing"
)

// TestLogRing (release 0.17): the ring keeps the newest lines; tail filters the level and limits the size.
func TestLogRing(t *testing.T) {
	r := &logRing{}
	log := slog.New(newRingHandler(slog.DiscardHandler, r))
	for i := range logRingLines + 10 {
		log.Info("line", "n", i)
	}
	log.Debug("a debug line")
	log.Warn("a warning")
	all := string(r.tail(slog.LevelDebug, debugAnswerMax))
	lines := strings.Split(strings.TrimSpace(all), "\n")
	if len(lines) != logRingLines || strings.Contains(all, "n=9 ") || !strings.Contains(lines[0], "n=12") {
		t.Fatalf("%d lines, first %q", len(lines), lines[0])
	}
	if !strings.Contains(all, "a debug line") || strings.Contains(string(r.tail(slog.LevelInfo, debugAnswerMax)), "a debug line") {
		t.Error("the level filter")
	}
	if got := string(r.tail(slog.LevelWarn, debugAnswerMax)); strings.Count(got, "\n") != 1 || !strings.Contains(got, "a warning") {
		t.Errorf("warn: %q", got)
	}
	small := r.tail(slog.LevelDebug, 200)
	if len(small) > 200 || !strings.Contains(string(small), "a warning") {
		t.Errorf("the size limit: %d bytes %q", len(small), small)
	}
	// The attributes of a derived logger are in the ring too.
	log.With("component", "dns").Info("x")
	if got := string(r.tail(slog.LevelInfo, 100)); !strings.Contains(got, "component=dns") {
		t.Errorf("with: %q", got)
	}
}
