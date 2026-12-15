package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scm2342/magrathea/internal/signer"
)

// TestSignerFilesProtection (plan 57 step i): the signer knows how it keeps the wrapping key: a systemd credential
// (Linux), a file of -wrapping-key (OpenBSD and FreeBSD), or none (plain key files: a lab).
func TestSignerFilesProtection(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "wrapping-key")
	if err := os.WriteFile(key, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, p, err := signerFiles(filepath.Join(dir, "k1"), key); err != nil || p != signer.ProtectionFile {
		t.Errorf("-wrapping-key: %q %v", p, err)
	}
	if _, p, err := signerFiles(filepath.Join(dir, "k2"), ""); err != nil || p != signer.ProtectionNone {
		t.Errorf("no key: %q %v", p, err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if _, p, err := signerFiles(filepath.Join(dir, "k3"), ""); err != nil || p != signer.ProtectionCredential {
		t.Errorf("the credential: %q %v", p, err)
	}
}
