//go:build unix && !magrathea_agent

package main

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// TestChownTreeHardLink (S-367, SR-2026-12-15b): root gives the folder of the signer to the signer user before each
// start. A hard link in it to a file outside (OpenBSD and FreeBSD have no protected_hardlinks) must not change the owner
// of that file; also no FIFO or device. Regular files with one link and folders change.
func TestChownTreeHardLink(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "signer")
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "master.passwd")
	for _, f := range []string{outside, filepath.Join(dir, "keys", "node.key")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(outside, filepath.Join(dir, "x")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	var changed []string
	if err := chownTreeWith(dir, func(r *os.Root, p string) error { changed = append(changed, p); return nil }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(changed)
	if want := []string{".", "keys", "keys/node.key"}; !slices.Equal(changed, want) {
		t.Errorf("changed %v, want %v", changed, want)
	}
}
