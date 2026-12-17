package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestLinkFile (F41 of the security review of 0.11.0): the link of the GUI goes to the browser through a file of
// mode 0600 in a directory of mode 0700, not through the arguments of a process.
func TestLinkFile(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	u := "http://localhost:4000/s/abc/#secret&x=<y>"
	file, err := linkFile(u)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(file)
	if err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file %v %v", fi, err)
	}
	di, err := os.Stat(filepath.Dir(file))
	if err != nil || (testplatform.UnixModes() && di.Mode().Perm() != 0o700) {
		t.Fatalf("dir %v %v", di, err)
	}
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), `content="0;url=http://localhost:4000/s/abc/#secret&amp;x=&lt;y&gt;"`) {
		t.Fatalf("page %s", b)
	}
}
