package nebularun

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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

// TestNebulaWrapDPAPIElsewhere: the path of a DPAPI blob outside Windows is an error, not a Nebula without its key.
func TestNebulaWrapDPAPIElsewhere(t *testing.T) {
	if filepath.Separator == '\\' {
		t.Skip("Windows: TestNebulaWrapOfDPAPI")
	}
	p := filepath.Join(t.TempDir(), "nebula-key.dpapi")
	_ = os.WriteFile(p, []byte("blob"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(DPAPIKeyEnv, p)
	if w, err := nebulaWrap(); err == nil {
		t.Fatalf("nebulaWrap = %x", w)
	}
}
