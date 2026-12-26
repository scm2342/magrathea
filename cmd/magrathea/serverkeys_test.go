//go:build !magrathea_agent && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/signer"
)

// TestServerWrapKeys (ADR-0100, question 611): server run takes the wrapping keys from -wrapping-key and
// -nebula-wrapping-key (file) or the credentials of the unit (the seal of key-protection); without them it stops,
// unless -allow-plain-keys (plain key files).
func TestServerWrapKeys(t *testing.T) {
	dir := t.TempDir()
	creds := t.TempDir()
	for _, n := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(strings.Repeat(n, 32)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	w, err := serverWrapKeys(dir, filepath.Join(dir, "a"), filepath.Join(dir, "b"), false)
	if err != nil || w.Protection != signer.ProtectionFile || string(w.Server) != strings.Repeat("a", 32) ||
		string(w.Nebula) != strings.Repeat("b", 32) {
		t.Fatalf("files: %+v %v", w, err)
	}
	if _, err := serverWrapKeys(dir, filepath.Join(dir, "a"), "", false); err == nil {
		t.Error("only one file")
	}
	// No wrapping key: the start stops; -allow-plain-keys: plain files.
	if _, err := serverWrapKeys(dir, "", "", false); err == nil || !strings.Contains(err.Error(), "-allow-plain-keys") {
		t.Errorf("no key: %v", err)
	}
	if w, err := serverWrapKeys(dir, "", "", true); err != nil || w != nil {
		t.Errorf("-allow-plain-keys: %+v %v", w, err)
	}
	// Under systemd: a unit without the credentials of the server (an old unit file) stops.
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	if _, err := serverWrapKeys(dir, "", "", false); err == nil {
		t.Error("a unit without the credentials")
	}
	if w, err := serverWrapKeys(dir, "", "", true); err != nil || w != nil {
		t.Errorf("a unit without the credentials, -allow-plain-keys: %+v %v", w, err)
	}
	// Only one credential: an error (also with -allow-plain-keys).
	if err := os.WriteFile(filepath.Join(creds, "server-key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := serverWrapKeys(dir, "", "", true); err == nil {
		t.Error("only server-key")
	}
	if err := os.WriteFile(filepath.Join(creds, "nebula-key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if w, err := serverWrapKeys(dir, "", "", false); err != nil || w.Protection != signer.ProtectionHost {
		t.Errorf("the credentials without a seal file: %+v %v", w, err)
	}
	for seal, want := range map[string]string{"tpm\n": signer.ProtectionCredential, "host\n": signer.ProtectionHost} {
		if err := os.WriteFile(filepath.Join(dir, signerSealFile), []byte(seal), 0o644); err != nil {
			t.Fatal(err)
		}
		if w, err := serverWrapKeys(dir, "", "", false); err != nil || w.Protection != want {
			t.Errorf("the seal %q: %+v %v", seal, w, err)
		}
	}
	if err := os.WriteFile(filepath.Join(creds, "nebula-key"), make([]byte, 16), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := serverWrapKeys(dir, "", "", false); err == nil {
		t.Error("a wrapping key of 16 bytes")
	}
}

// TestMakeServerKeys (ADR-0100, the design review A2 and A7): server -make-wrapping-keys makes server-key.cred with the
// name server-key and server-nebula-key.cred with the name nebula-key, with the seal of the host; it refuses a new
// wrapping key while encrypted key files are there.
func TestMakeServerKeys(t *testing.T) {
	type call struct{ name, file, withKey string }
	var made []call
	mk := func(dir string) func(name, file, withKey string) error {
		return func(name, file, withKey string) error {
			made = append(made, call{name, file, withKey})
			return os.WriteFile(filepath.Join(dir, file), []byte("cred"), 0o600)
		}
	}
	dir := t.TempDir()
	if err := makeServerKeysWith(dir, true, mk(dir)); err != nil {
		t.Fatal(err)
	}
	want := []call{{"server-key", "server-key.cred", "host+tpm2"}, {"nebula-key", "server-nebula-key.cred", "host+tpm2"}}
	if len(made) != 2 || made[0] != want[0] || made[1] != want[1] {
		t.Errorf("made %v", made)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, signerSealFile)); string(b) != "tpm\n" {
		t.Errorf("seal %q", b)
	}
	// Again: nothing to do.
	made = nil
	if err := makeServerKeysWith(dir, false, mk(dir)); err != nil || len(made) != 0 {
		t.Errorf("again: %v %v", made, err)
	}
	// A host without a TPM.
	dir2 := t.TempDir()
	if err := makeServerKeysWith(dir2, false, mk(dir2)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir2, signerSealFile)); string(b) != "host\n" {
		t.Errorf("seal %q", b)
	}
	// A lost credential with encrypted key files: refused, no new credential.
	if err := os.MkdirAll(filepath.Join(dir2, "keys"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "keys", "credential.key.enc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir2, "server-key.cred")); err != nil {
		t.Fatal(err)
	}
	made = nil
	if err := makeServerKeysWith(dir2, false, mk(dir2)); err == nil || !strings.Contains(err.Error(), "the keys of "+
		"this node are lost") || len(made) != 0 {
		t.Errorf("a lost credential: %v %v", made, err)
	}
}

// TestServerDirBeforeSubcommand (SR-2026-12-26b, C-01): -dir of `magrathea server` is only for -make-wrapping-keys. Before
// a subcommand it is a usage error, not a flag that the command ignores (then the subcommand opened the default dir).
func TestServerDirBeforeSubcommand(t *testing.T) {
	if serverNodeUnsupported != "" {
		t.Skip(serverNodeUnsupported + " is not a server node: magrathea server stops before its flags")
	}
	for _, sub := range []string{"revoke-local", "recover", "run", "init"} {
		var out, errb strings.Builder
		code := run([]string{"server", "-dir", t.TempDir(), sub, "x"}, &out, &errb)
		if code != 2 || !strings.Contains(errb.String(), "-dir after the command") {
			t.Errorf("%s: code %d, stderr %q", sub, code, errb.String())
		}
	}
}

// TestCredentialArgsNoPCR (SR-2026-12-26b, S-580): each seal with the TPM binds to no PCR, also with an older systemd
// (its default was PCR 7).
func TestCredentialArgsNoPCR(t *testing.T) {
	got := strings.Join(credentialArgs("server-key", "host+tpm2"), " ")
	if got != "encrypt --name=server-key --with-key=host+tpm2 --tpm2-pcrs= - -" {
		t.Errorf("tpm: %q", got)
	}
	if got := strings.Join(credentialArgs("nebula-key", "host"), " "); got != "encrypt --name=nebula-key --with-key=host - -" {
		t.Errorf("host: %q", got)
	}
}
