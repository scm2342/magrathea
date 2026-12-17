package generation

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWindowsCurrentFolder (plan 52 step e): current is a folder (no link) with the files of its generation; a
// change that stops between its two renames leaves the old current, which the next read takes back.
func TestWindowsCurrentFolder(t *testing.T) {
	s := Store{Base: t.TempDir()}
	for _, v := range []string{"1", "2"} {
		if _, err := s.Write(map[string][]byte{"nebula.yml": []byte(v)}); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Lstat(filepath.Join(s.Base, "current"))
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("current: %v, %v", fi, err)
	}
	if p, err := s.target("previous"); err != nil || p != 1 {
		t.Errorf("previous: %d, %v", p, err)
	}
	// A crash after the first rename: current has the name of an old current.
	if err := os.Rename(filepath.Join(s.Base, "current"), filepath.Join(s.Base, oldPrefix+"x")); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Current(); err != nil || n != 2 {
		t.Fatalf("Current after the crash: %d, %v", n, err)
	}
	if b, err := s.Read("nebula.yml"); err != nil || string(b) != "2" {
		t.Errorf("Read after the crash: %q, %v", b, err)
	}
	if _, err := s.Write(map[string][]byte{targetFile: nil}); err == nil {
		t.Error("a file .target accepted")
	}
}
