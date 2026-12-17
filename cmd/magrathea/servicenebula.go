package main

import (
	"os"
	"path/filepath"
	"time"
)

// serviceNebulaWanted tells whether Nebula runs: the configuration exists, and the device is not disconnected
// (ADR-0066) and not in "Forget network" (S-96: the marker forgotten; the agent waits for the stop).
func serviceNebulaWanted(dir string) bool {
	_, cerr := os.Stat(filepath.Join(dir, "current", "nebula.yml"))
	_, derr := os.Lstat(filepath.Join(dir, "disconnected"))
	_, ferr := os.Lstat(filepath.Join(dir, "forgotten"))
	return cerr == nil && derr != nil && ferr != nil
}

// missingConfigGrace is the time that the configuration of a running Nebula can be missing before the service stops
// Nebula (S-394).
const missingConfigGrace = 5 * time.Second

// nebulaWant is serviceNebulaWanted with a grace time for a missing configuration (S-394): on Windows the agent
// changes current with two renames (no atomic change of a link), and between them current is missing. A running
// Nebula stops only when the configuration is missing for missingConfigGrace; the markers stop it at once.
type nebulaWant struct{ missing time.Time }

func (w *nebulaWant) wanted(dir string, running bool, now time.Time) bool {
	if serviceNebulaWanted(dir) {
		w.missing = time.Time{}
		return true
	}
	_, derr := os.Lstat(filepath.Join(dir, "disconnected"))
	_, ferr := os.Lstat(filepath.Join(dir, "forgotten"))
	if !running || derr == nil || ferr == nil {
		w.missing = time.Time{}
		return false
	}
	if w.missing.IsZero() {
		w.missing = now
	}
	return now.Sub(w.missing) <= missingConfigGrace
}
