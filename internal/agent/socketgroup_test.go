//go:build linux || darwin || openbsd || freebsd

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSocketGroupSet (plan 51, level B on the Mac; plan 57): the agent does not change the group of its socket when the
// socket has it already. On macOS, OpenBSD and FreeBSD a new file gets the group of its folder (the supervisor makes
// the folder with the group admin or wheel), and the agent (_magrathea, not a member of it) may not chown to it.
func TestSocketGroupSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// The BSDs give a new file the group of its folder: the own group explicitly.
	if err := os.Chown(p, -1, os.Getgid()); err != nil {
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
