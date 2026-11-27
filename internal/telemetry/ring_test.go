package telemetry

import (
	"io"
	"log/slog"
	"strings"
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

// TestRingClean (F33 of the security review of 0.11.0): a URL path of an unauthenticated request is in a record;
// the ring has no control characters for the terminals and the AI agents of the admins.
func TestRingClean(t *testing.T) {
	r := NewRing(3)
	log := slog.New(r.Handler(slog.NewTextHandler(io.Discard, nil)))
	log.Info("refused\x1b[2J", "path", "/x\x1b]0;owned\x07\nlevel=ERROR", "\x1bkey", 1)
	got, _ := r.Since(0, slog.LevelDebug, "")
	if len(got) != 1 {
		t.Fatalf("%d records", len(got))
	}
	e := got[0]
	all := e.Message
	for k, v := range e.Attrs {
		all += k + v
	}
	if strings.ContainsAny(all, "\x1b\x07\n") {
		t.Fatalf("record %q %q", e.Message, e.Attrs)
	}
	if e.Attrs["path"] != `/x\x1b]0;owned\x07\x0alevel=ERROR` {
		t.Errorf("path %q", e.Attrs["path"])
	}
}
