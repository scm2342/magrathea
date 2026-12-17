package main

import (
	"os"
	"path/filepath"
)

// serviceNebulaWanted tells whether Nebula runs: the configuration exists, and the device is not disconnected
// (ADR-0066) and not in "Forget network" (S-96: the marker forgotten; the agent waits for the stop).
func serviceNebulaWanted(dir string) bool {
	_, cerr := os.Stat(filepath.Join(dir, "current", "nebula.yml"))
	_, derr := os.Lstat(filepath.Join(dir, "disconnected"))
	_, ferr := os.Lstat(filepath.Join(dir, "forgotten"))
	return cerr == nil && derr != nil && ferr != nil
}
