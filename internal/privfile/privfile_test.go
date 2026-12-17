package privfile

import (
	"os"
	"path/filepath"
	"testing"
)

// TestRestrict (S-386): Restrict of a file and a folder has no error on each platform (on Unix the mode protects the
// file; the test of the DACL is privfile_windows_test.go).
func TestRestrict(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, dir} {
		if err := Restrict(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := Restrict(filepath.Join(dir, "missing")); err == nil && restricts {
		t.Error("no error for a missing file")
	}
}
