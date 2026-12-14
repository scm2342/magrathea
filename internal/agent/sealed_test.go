package agent

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/scm2342/magrathea/internal/keystore"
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
	if fi, _ := os.Stat(filepath.Join(dir, SealedNebula)); fi.Mode().Perm() != 0o640 {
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

// TestKeysOfSupervisor (plan 51, ADR-0080): on macOS the root supervisor gives the two wrapping keys of the keychain
// through a pipe; the agent uses the encrypted keys and reports the protection "keychain".
func TestKeysOfSupervisor(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	s, n := wrapKeys()
	c := exec.Command("true")
	if err := keystore.PassKeys(c, append(append([]byte{}, s...), n...)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keystore.KeysFDEnv, strconv.Itoa(ownFD(t, c.ExtraFiles[0])))
	dir := t.TempDir()
	a := New(Options{Dir: dir})
	k, ok := a.opt.Keys.(SealedKeys)
	if !ok || !bytes.Equal(k.Signing, s) || !bytes.Equal(k.Nebula, n) {
		t.Fatalf("the keys: %T %v", a.opt.Keys, ok)
	}
	_ = os.WriteFile(filepath.Join(dir, ProtectionFile), []byte("keychain\n"), 0o644)
	if p := keyProtection(k, dir); p != "keychain" {
		t.Errorf("the protection %q", p)
	}
	// The read closed the descriptor; no other file of the test may own its number. Else the garbage collector
	// closes the number later, when another file has it (TestS264ForgetReleasesHost failed with "bad file
	// descriptor" in the check go-test).
	f, err := os.Create(filepath.Join(dir, "after"))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.GC()
	if _, err := f.WriteString("x"); err != nil {
		t.Errorf("a new file after the read: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("a new file after the read: %v", err)
	}
}

// ownFD returns a copy of the descriptor of f for the reader of the environment variable, and closes f: the reader
// closes its descriptor, and two files must not own one number (else the garbage collector closes it a second time,
// when another file of the test has the number).
func ownFD(t *testing.T, f *os.File) int {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return fd
}
