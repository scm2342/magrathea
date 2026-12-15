//go:build openbsd || freebsd

package main

import (
	"slices"
	"testing"
)

// TestBSDPurgeFolders (plan 57 step i): uninstall -purge of a device removes the state folder and the folders of the
// two sockets. A folder that stays has the ID of the removed user _magrathea, and the next system user with that ID
// (for example the user of a signer) would own it.
func TestBSDPurgeFolders(t *testing.T) {
	got := devicePurgeFolders()
	for _, want := range []string{"/var/db/magrathea", "/var/run/magrathea", "/var/run/magrathea-agent"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %v", want, got)
		}
	}
}
