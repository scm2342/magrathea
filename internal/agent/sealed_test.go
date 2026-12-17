package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
)

func wrapKeys() (signing, nebula []byte) {
	return bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
}

// TestSealedKeys (ADR-0062): the keys are encrypted (no plain key in the directory); the Nebula key is 0640 (the
// process of Nebula reads it) and opens only with nebula-key, the signing key only with agent-key; a rotation slot
// moves to the current keys.
func TestSealedKeys(t *testing.T) {
	dir := t.TempDir()
	s, n := wrapKeys()
	k := SealedKeys{Dir: dir, Signing: s, Nebula: n}
	pub, signer, err := k.Make(SlotCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.NebulaPublic(SlotCurrent); err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("the Nebula key: %v", err)
	}
	if got, err := k.Signer(SlotCurrent); err != nil || !bytes.Equal(got.Public().Key, signer.Public().Key) {
		t.Fatalf("the signing key: %v", err)
	}
	for _, f := range []string{SealedSigning, SealedNebula} {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		if strings.Contains(string(b), "PRIVATE KEY") || strings.Contains(string(b), "NEBULA") {
			t.Errorf("%s is not encrypted", f)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, SealedNebula)); testplatform.UnixModes() && fi.Mode().Perm() != 0o640 {
		t.Errorf("the Nebula key: mode %v", fi.Mode())
	}
	// The wrapping keys are not exchangeable.
	if _, err := (SealedKeys{Dir: dir, Signing: n, Nebula: s}).Signer(SlotCurrent); err == nil {
		t.Error("the signing key opens with nebula-key")
	}
	if _, _, err := k.Make(SlotNext); err != nil || !k.Complete(SlotNext) {
		t.Fatal(err)
	}
	next, _ := k.Signer(SlotNext)
	if err := k.Promote(); err != nil {
		t.Fatal(err)
	}
	if got, err := k.Signer(SlotCurrent); err != nil || !bytes.Equal(got.Public().Key, next.Public().Key) {
		t.Errorf("after the rotation: %v", err)
	}
}

// TestMigrateKeys (ADR-0062): the plain keys of an earlier release are encrypted, the plain files go; without plain
// keys, nothing occurs.
func TestMigrateKeys(t *testing.T) {
	dir := t.TempDir()
	plain := FileKeys{Dir: dir}
	_, signer, err := plain.Make(SlotCurrent)
	if err != nil {
		t.Fatal(err)
	}
	nebPub, _ := plain.NebulaPublic(SlotCurrent)
	s, n := wrapKeys()
	k := SealedKeys{Dir: dir, Signing: s, Nebula: n}
	if m, err := k.migrate(SlotCurrent); err != nil || !m {
		t.Fatalf("migrate: %v %v", m, err)
	}
	if plain.Complete(SlotCurrent) {
		t.Error("the plain files stay")
	}
	if got, err := k.Signer(SlotCurrent); err != nil || !bytes.Equal(got.Public().Key, signer.Public().Key) {
		t.Errorf("the signing key after the migration: %v", err)
	}
	if got, err := k.NebulaPublic(SlotCurrent); err != nil || !bytes.Equal(got, nebPub) {
		t.Errorf("the Nebula key after the migration: %v", err)
	}
	if m, err := k.migrate(SlotCurrent); err != nil || m {
		t.Errorf("a second migration: %v %v", m, err)
	}
}

// TestCredentialKeys: the two credentials of the unit; none: plain files; one without the other, or a wrong size:
// an error.
func TestCredentialKeys(t *testing.T) {
	dir := t.TempDir()
	if s, _, err := credentialKeys(dir); s != nil || err != nil {
		t.Errorf("no credentials: %v %v", s, err)
	}
	s, n := wrapKeys()
	_ = os.WriteFile(filepath.Join(dir, CredAgentKey), s, 0o600)
	if _, _, err := credentialKeys(dir); err == nil {
		t.Error("agent-key without nebula-key accepted")
	}
	_ = os.WriteFile(filepath.Join(dir, CredNebulaKey), n[:10], 0o600)
	if _, _, err := credentialKeys(dir); err == nil {
		t.Error("a short key accepted")
	}
	_ = os.WriteFile(filepath.Join(dir, CredNebulaKey), n, 0o600)
	if gs, gn, err := credentialKeys(dir); err != nil || !bytes.Equal(gs, s) || !bytes.Equal(gn, n) {
		t.Errorf("the credentials: %v", err)
	}
	if keyProtection(FileKeys{}, dir) != "none" || keyProtection(SealedKeys{}, dir) != "host" {
		t.Error("the protection without the file")
	}
	_ = os.WriteFile(filepath.Join(dir, ProtectionFile), []byte("tpm\n"), 0o644)
	if keyProtection(SealedKeys{}, dir) != "tpm" {
		t.Error("the protection with a TPM")
	}
}
