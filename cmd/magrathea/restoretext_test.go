//go:build !magrathea_agent

package main

import (
	"strings"
	"testing"
)

// TestRestoreText (S-594): the restore shows the time of the backup, and says that the revocations after it are lost.
func TestRestoreText(t *testing.T) {
	out := restoreText(restoreArgs{file: "home.mgbackup", name: "n1", dir: "/var/lib/magrathea-server"},
		"network home, made 2026-12-04T02:00:00Z by node n1")
	for _, want := range []string{"home.mgbackup", "2026-12-04T02:00:00Z", "WARNING", "revoked", "removed", "audit"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in %q", want, out)
		}
	}
}
