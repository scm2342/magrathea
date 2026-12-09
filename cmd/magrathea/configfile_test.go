//go:build !magrathea_agent

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWritePrivate (S-203, SR-2026-12-09): config export -out gives the file the mode 0600, also a file that exists
// (for example 0644 from a checkout), before it writes the document.
func TestWritePrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "network.yaml")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the mode: %v %v", fi.Mode(), err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Errorf("the content: %q", b)
	}
}

