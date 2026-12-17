package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestRotatingLog (S-182): the service rotates its log by the size; a new file and an old file of an older release
// get the mode 0640; at most keep old files.
func TestRotatingLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "magrathea.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &rotatingLog{path: path, max: 10, keep: 2, gid: -1}
	t.Cleanup(func() { // Windows can not remove an open file
		if r.f != nil {
			r.f.Close()
		}
	})
	for _, line := range []string{"aaaa\n", "bbbbbbb\n", "cc\n", "ddddddd\n", "eeeeeee\n"} {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	if got := read(path); got != "eeeeeee\n" {
		t.Errorf("the log: %q", got)
	}
	if got := read(path + ".0"); got != "ddddddd\n" {
		t.Errorf("the log .0: %q", got)
	}
	if got := read(path + ".1"); got != "cc\n" {
		t.Errorf("the log .1: %q", got)
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Errorf("more than keep old files: %v", err)
	}
	for _, p := range []string{path, path + ".0"} {
		if fi, err := os.Stat(p); err != nil || (testplatform.UnixModes() && fi.Mode().Perm() != 0o640) {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	if strings.Contains(read(path)+read(path+".0")+read(path+".1"), "old") {
		t.Error("the oldest lines stay")
	}
}
