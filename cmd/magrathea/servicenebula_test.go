package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestNebulaWantGrace (S-394): the agent changes current on Windows with two renames; between them the configuration
// is missing for a moment. The service stops a running Nebula only when the configuration is missing for 5 s; it
// starts no Nebula without one, and the markers disconnected and forgotten stop it at once.
func TestNebulaWantGrace(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "current", "nebula.yml")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
		t.Fatal(err)
	}
	var w nebulaWant
	t0 := time.Unix(1000, 0)
	if w.wanted(dir, false, t0) {
		t.Error("no configuration, not running: wanted")
	}
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !w.wanted(dir, true, t0) {
		t.Error("the configuration: not wanted")
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if !w.wanted(dir, true, t0.Add(time.Second)) || !w.wanted(dir, true, t0.Add(5*time.Second)) {
		t.Error("the configuration missing for a moment: Nebula stops")
	}
	if w.wanted(dir, true, t0.Add(7*time.Second)) {
		t.Error("the configuration missing for 6 s: Nebula runs")
	}
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !w.wanted(dir, true, t0.Add(8*time.Second)) {
		t.Error("the configuration again: not wanted")
	}
	if err := os.WriteFile(filepath.Join(dir, "disconnected"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if w.wanted(dir, true, t0.Add(9*time.Second)) {
		t.Error("disconnected: wanted")
	}
}
