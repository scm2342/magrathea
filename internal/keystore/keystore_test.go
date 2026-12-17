package keystore

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestStore (F12 of plan 30, ADR-0049): a key file is encrypted with the wrapping key; another wrapping key, a
// changed file or a file under another name does not open.
func TestStore(t *testing.T) {
	dir := t.TempDir()
	wrap := make([]byte, 32)
	_, _ = rand.Read(wrap)
	s, err := New(dir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("-----BEGIN PRIVATE KEY-----\nsecret\n")
	if err := s.Write("node.key", secret); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "node.key"))
	if err != nil || bytes.Contains(raw, []byte("secret")) {
		t.Fatalf("the file has the plain key (%v)", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "node.key")); testplatform.UnixModes() && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if got, err := s.Read("node.key"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("read: %q %v", got, err)
	}
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	o, _ := New(dir, other)
	if _, err := o.Read("node.key"); err == nil {
		t.Error("opened with another wrapping key")
	}
	// Under another name (a swap of two key files): refused.
	if err := os.WriteFile(filepath.Join(dir, "vote.key"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read("vote.key"); err == nil {
		t.Error("opened under another name")
	}
	raw[len(raw)-1] ^= 1
	_ = os.WriteFile(filepath.Join(dir, "node.key"), raw, 0o600)
	if _, err := s.Read("node.key"); err == nil {
		t.Error("opened a changed file")
	}
	if _, err := New(dir, []byte("short")); err == nil {
		t.Error("a wrapping key of 5 bytes")
	}
	if err := s.Write("../escape", secret); err == nil {
		t.Error("a name with a path")
	}
	// Rename keeps the content readable under the new name (a rotation moves next keys to current ones).
	_ = s.Write("node-next.key", secret)
	if err := s.Rename("node-next.key", "node.key"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Read("node.key"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("after the rename: %q %v", got, err)
	}
}
