package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestProcessSwitcher (release 0.33, ADR-0066): the stop signals the process of the pid file and returns when no
// Nebula answers; the start waits for `up` and fails at the end of its context.
func TestProcessSwitcher(t *testing.T) {
	dir := t.TempDir()
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Skip("no sleep:", err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	pidFile := filepath.Join(dir, "nebula.pid")
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(c.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := ProcessSwitcher{PidFile: pidFile, NebulaSocket: filepath.Join(dir, "nebula.sock"), Poll: 10 * time.Millisecond}
	if err := s.StopNebula(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = c.Process.Kill()
		t.Fatal("the process of the pid file did not get SIGTERM")
	}
	// A pid file of a process that ended: no error.
	if err := s.StopNebula(context.Background()); err != nil {
		t.Fatalf("stop again: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := s.StartNebula(ctx); err == nil {
		t.Fatal("start without a Nebula: no error")
	}
}
