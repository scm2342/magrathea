//go:build !magrathea_agent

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
	// S-366 (SR-2026-12-15b): the credential reports the seal of the file key-protection (the unit
	// magrathea-signer-key writes it): tpm gives credential; host, or no file, gives host (a copy of the disk has the
	// key).
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if _, p, err := signerFiles(filepath.Join(dir, "k3"), ""); err != nil || p != signer.ProtectionHost {
		t.Errorf("the credential without a seal file: %q %v", p, err)
	}
	for seal, want := range map[string]string{"tpm\n": signer.ProtectionCredential, "host\n": signer.ProtectionHost} {
		if err := os.WriteFile(filepath.Join(dir, signerSealFile), []byte(seal), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, p, err := signerFiles(filepath.Join(dir, "k3"), ""); err != nil || p != want {
			t.Errorf("the seal %q: %q %v", seal, p, err)
		}
	}
}

// TestMakeWrappingKeySeal (S-366): signer -make-wrapping-key seals the new credential explicitly (the TPM and the host
// key when the host has a TPM, else the host key) and writes the seal into key-protection; for a credential of an
// older release it writes the seal of the host (the credential was made with the default of systemd-creds).
func TestMakeWrappingKeySeal(t *testing.T) {
	seal := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, signerSealFile))
		return string(b)
	}
	var made []string
	mk := func(withKey string) error { made = append(made, withKey); return nil }
	dir := t.TempDir()
	if err := makeWrappingKeyWith(dir, true, mk); err != nil || seal(dir) != "tpm\n" ||
		len(made) != 1 || made[0] != "host+tpm2" {
		t.Errorf("a TPM: %q %v %v", seal(dir), made, err)
	}
	dir, made = t.TempDir(), nil
	if err := makeWrappingKeyWith(dir, false, mk); err != nil || seal(dir) != "host\n" ||
		len(made) != 1 || made[0] != "host" {
		t.Errorf("no TPM: %q %v %v", seal(dir), made, err)
	}
	// A credential of an older release: only the seal file.
	dir, made = t.TempDir(), nil
	if err := os.WriteFile(filepath.Join(dir, "wrapping-key.cred"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makeWrappingKeyWith(dir, false, mk); err != nil || seal(dir) != "host\n" || len(made) != 0 {
		t.Errorf("an old credential: %q %v %v", seal(dir), made, err)
	}
	// Both exist: nothing changes.
	if err := makeWrappingKeyWith(dir, true, mk); err != nil || seal(dir) != "host\n" || len(made) != 0 {
		t.Errorf("both exist: %q %v %v", seal(dir), made, err)
	}
}
