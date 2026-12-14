package nebularun

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/slackhq/nebula/config"
)

// TestSealedKey (ADR-0062): pki.key that ends with .enc is decrypted with the credential nebula-key into the settings
// (an inline PEM); a plain path stays; without the credential, an error.
func TestSealedKey(t *testing.T) {
	keys, creds := t.TempDir(), t.TempDir()
	wrap := bytes.Repeat([]byte{7}, 32)
	ks, err := keystore.New(keys, wrap)
	if err != nil {
		t.Fatal(err)
	}
	pem := "-----BEGIN NEBULA X25519 PRIVATE KEY-----\nAAAA\n-----END NEBULA X25519 PRIVATE KEY-----\n"
	if err := ks.WriteMode("nebula.key.enc", []byte(pem), 0o640); err != nil {
		t.Fatal(err)
	}
	load := func(key string) *config.C {
		c := config.NewC(slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err := c.LoadString("pki:\n  key: " + key + "\n"); err != nil {
			t.Fatal(err)
		}
		return c
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	w, werr := nebulaWrap()
	if err := sealedKey(load(filepath.Join(keys, "nebula.key.enc")), w, werr); err == nil {
		t.Error("an encrypted key without the credential")
	}
	_ = os.WriteFile(filepath.Join(creds, "nebula-key"), wrap, 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	w, werr = nebulaWrap()
	c := load(filepath.Join(keys, "nebula.key.enc"))
	if err := sealedKey(c, w, werr); err != nil || c.GetString("pki.key", "") != pem {
		t.Errorf("the decrypted key: %v %q", err, c.GetString("pki.key", ""))
	}
	c = load("/var/lib/magrathea/keys/nebula.key")
	if err := sealedKey(c, w, werr); err != nil || c.GetString("pki.key", "") != "/var/lib/magrathea/keys/nebula.key" {
		t.Errorf("a plain key: %v", err)
	}
}

// TestNebulaWrapOfSupervisor (plan 51, ADR-0080): on macOS the root supervisor gives nebula-key through a pipe; Nebula
// reads it once at the start (a reload uses the key in memory).
func TestNebulaWrapOfSupervisor(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	wrap := bytes.Repeat([]byte{9}, 32)
	c := exec.Command("true")
	if err := keystore.PassKeys(c, wrap); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keystore.KeysFDEnv, strconv.Itoa(ownFD(t, c.ExtraFiles[0])))
	got, err := nebulaWrap()
	if err != nil || !bytes.Equal(got, wrap) {
		t.Fatalf("the key of the pipe: %v %v", got, err)
	}
	if got, err := nebulaWrap(); err != nil || got != nil {
		t.Errorf("a second read: %v %v", got, err)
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
