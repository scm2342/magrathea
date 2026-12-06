//go:build linux || darwin

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSocketGroupSet (plan 51, level B on the Mac): the agent does not change the group of its socket when the socket
// has it already. On macOS a new file gets the group of its folder (the supervisor makes the folder with the group
// admin), and the agent (_magrathea, not a member of admin) may not chown to admin.
func TestSocketGroupSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !groupIs(p, os.Getgid()) {
		t.Error("the own group is not seen")
	}
	if groupIs(p, os.Getgid()+1) {
		t.Error("another group is seen")
	}
	if groupIs(filepath.Join(t.TempDir(), "missing"), os.Getgid()) {
		t.Error("a missing file")
	}
}
