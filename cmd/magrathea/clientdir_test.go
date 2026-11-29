//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestClientDir (a bug of release 0.16): with the systemd or NixOS agent installed but not joined, its state
// directory is not searchable for a normal user (0750, group magrathea); the CLI took that for "joined" and ignored
// the running magrathea up of the user. Now: a running up first; a directory that the user can not search counts
// only when the agent socket of the installation exists.
func TestClientDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, the permission check does not apply")
	}
	base := t.TempDir()
	system := filepath.Join(base, "var-lib-magrathea")
	if err := os.Mkdir(system, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(system, 0); err != nil { // not searchable for this user, as 0750 magrathea for alice
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(system, 0o700) })
	socket := filepath.Join(base, "agent.sock") // the socket of the systemd agent: missing (the agent does not run)
	up := filepath.Join(base, "home", ".local/state/magrathea")
	if err := os.MkdirAll(filepath.Join(up, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := clientDirFor(system, socket, up); got != up {
		t.Errorf("not joined, no up running, the up state exists: %s, want %s", got, up)
	}
	// A running up of this user: its directory (its pid file and its socket).
	if err := os.WriteFile(filepath.Join(up, "run", "up.pid"), []byte(fmt.Sprintln(os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(up, "run", "agent.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := clientDirFor(system, socket, up); got != up {
		t.Errorf("with a running up: %s, want %s", got, up)
	}
	// The systemd agent runs (its socket exists), and no up runs: the systemd directory, also unreadable.
	if err := os.Remove(filepath.Join(up, "run", "up.pid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := clientDirFor(system, socket, up); got != system {
		t.Errorf("with the systemd agent: %s, want %s", got, system)
	}
}
