package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoSQLiteOnMIPS (plans/09, spike cross-sqlite): modernc.org/sqlite does not build for MIPS, so the binary for
// these platforms must not import it (server_unsupported.go). A package that the agent or the signer uses must not
// import the state machine or the store (found by the release build of linux/mips64le, release 0.18).
func TestNoSQLiteOnMIPS(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go tool")
	}
	for _, arch := range []string{"mips", "mips64le"} {
		cmd := exec.Command("go", "list", "-deps", ".")
		cmd.Env = append(cmd.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list for %s: %v\n%s", arch, err, out)
		}
		for _, p := range strings.Fields(string(out)) {
			if strings.HasPrefix(p, "modernc.org/sqlite") || strings.HasPrefix(p, "modernc.org/libc") {
				t.Errorf("linux/%s: the binary imports %s", arch, p)
				break
			}
		}
	}
}
