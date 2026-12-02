package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteNoFollow (S-55): root writes a file of the data directory of the agent user as a new file: a link at its
// name is replaced, and the target of the link stays the same.
func TestWriteNoFollow(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(target, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "key-protection")); err != nil {
		t.Fatal(err)
	}
	if err := writeNoFollow(dir, "key-protection", []byte("host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "secret\n" {
		t.Errorf("the target of the link: %q", b)
	}
	fi, err := os.Lstat(filepath.Join(dir, "key-protection"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "key-protection")); string(b) != "host\n" {
		t.Errorf("the content: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a temporary file stays: %v", entries)
	}
}
