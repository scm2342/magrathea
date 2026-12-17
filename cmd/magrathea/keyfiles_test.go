//go:build !darwin && !openbsd && !freebsd && !windows

package main

import (
	"bytes"
	iofs "io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/scm2342/magrathea/contrib"
	"github.com/scm2342/magrathea/internal/testplatform"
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
	if err != nil || !fi.Mode().IsRegular() || (testplatform.UnixModes() && fi.Mode().Perm() != 0o644) {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "key-protection")); string(b) != "host\n" {
		t.Errorf("the content: %q", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a temporary file stays: %v", entries)
	}
}

// TestWithoutKeyProtection (S-56): on a host without systemd-creds of systemd 250, the units of a device load no
// credentials and do not need the unit magrathea-agent-key.
func TestWithoutKeyProtection(t *testing.T) {
	for out, want := range map[string]int{"systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT": 255, "systemd 249 (249.11)": 249,
		"": 0, "something else": 0} {
		if got := systemdVersion(out); got != want {
			t.Errorf("%q: %d, want %d", out, got, want)
		}
	}
	for _, u := range []string{"magrathea-agent", "magrathea-nebula"} {
		b, err := iofs.ReadFile(contrib.Files, "systemd/"+u+".service")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte("LoadCredentialEncrypted=")) {
			t.Fatalf("%s has no credentials: the test is old", u)
		}
		got := withoutKeyProtection(b)
		if bytes.Contains(got, []byte("LoadCredentialEncrypted=")) || bytes.Contains(got, []byte("magrathea-agent-key")) ||
			!bytes.Contains(got, []byte("ExecStart=")) {
			t.Errorf("%s:\n%s", u, got)
		}
	}
}
