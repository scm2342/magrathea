package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSelfInstallNote (S-385): install from the installed binary (the Path of the computer comes before the shim of
// Scoop) copies nothing: install says it, with the command of the new binary; another binary gets no note.
func TestSelfInstallNote(t *testing.T) {
	dir := t.TempDir()
	installed, other := filepath.Join(dir, "magrathea.exe"), filepath.Join(dir, "new.exe")
	for _, f := range []string{installed, other} {
		if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if n := selfInstallNote(installed, installed); !strings.Contains(n, "installed binary") || !strings.Contains(n, "scoop prefix magrathea") {
		t.Errorf("the note: %q", n)
	}
	if n := selfInstallNote(other, installed); n != "" {
		t.Errorf("a new binary: %q", n)
	}
	if n := selfInstallNote(other, filepath.Join(dir, "missing.exe")); n != "" {
		t.Errorf("the first installation: %q", n)
	}
}
