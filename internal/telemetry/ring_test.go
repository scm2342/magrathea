package telemetry

import (
	"io"
	"log/slog"
	"testing"
)

// TestRing: the ring keeps the newest records, filters by level and component, and signals a new record.
func TestRing(t *testing.T) {
	r := NewRing(3)
	log := slog.New(r.Handler(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.Info("one")
	log.With("component", "raft").Warn("two", "term", 3)
	_, wait := r.Since(0, slog.LevelDebug, "")
	log.Error("three")
	select {
	case <-wait:
	default:
		t.Fatal("no signal for a new record")
	}
	log.Debug("four")
	all, _ := r.Since(0, slog.LevelDebug, "")
	if len(all) != 3 || all[0].Message != "two" || all[2].Message != "four" || all[0].Seq != 2 {
		t.Fatalf("ring %+v", all)
	}
	if got, _ := r.Since(0, slog.LevelWarn, ""); len(got) != 2 {
		t.Errorf("warn and above: %+v", got)
	}
	if got, _ := r.Since(0, slog.LevelDebug, "raft"); len(got) != 1 || got[0].Attrs["term"] != "3" {
		t.Errorf("component raft: %+v", got)
	}
	if got, _ := r.Since(3, slog.LevelDebug, ""); len(got) != 1 || got[0].Message != "four" {
		t.Errorf("after 3: %+v", got)
	}
}
