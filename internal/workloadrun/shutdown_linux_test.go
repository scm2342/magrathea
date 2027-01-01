package workloadrun

import (
	"path/filepath"
	"testing"
	"time"
)

// startSleeper starts a server with a handler that sleeps and waits until the handler runs.
func startSleeper(t *testing.T) (*Server, string) {
	t.Helper()
	beat := filepath.Join(t.TempDir(), "beat")
	s, _, addr, _ := serve(t, "sleep", Config{Env: []string{"WORKLOADRUN_BEAT=" + beat, "WORKLOADRUN_BEAT_TAG=handler"}})
	dial(t, addr)
	for deadline := time.Now().Add(5 * time.Second); beats(t, beat, "handler") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the handler does not run")
		}
	}
	return s, beat
}

// TestShutdownGrace (plan 78 §4.7): a running handler gets the grace time, then SIGTERM and SIGKILL to its group;
// Shutdown returns when all handlers ended.
func TestShutdownGrace(t *testing.T) {
	s, beat := startSleeper(t)
	start := time.Now()
	s.Shutdown(700*time.Millisecond, nil)
	if d := time.Since(start); d < 700*time.Millisecond || d > 5*time.Second {
		t.Errorf("Shutdown returned after %v", d)
	}
	if !stopsBeating(t, beat, "handler") {
		t.Error("the handler runs after Shutdown")
	}
}

// TestShutdownSkip (plan 78 §4.7): a second signal (skip) ends the grace time at once.
func TestShutdownSkip(t *testing.T) {
	s, beat := startSleeper(t)
	skip := make(chan struct{})
	time.AfterFunc(200*time.Millisecond, func() { close(skip) })
	start := time.Now()
	s.Shutdown(time.Hour, skip)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Shutdown returned after %v", d)
	}
	if !stopsBeating(t, beat, "handler") {
		t.Error("the handler runs after Shutdown")
	}
}
