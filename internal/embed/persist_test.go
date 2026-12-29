//go:build unix

package embed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/manifest"
)

// TestPersistError (S-639, SR-2026-12-29): a failed write of the state stays an error of the status until a write
// passes; another call that passes does not hide it.
func TestPersistError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := filepath.Join(t.TempDir(), "keys")
	k, err := openKeyDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer k.close()
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	in := &Instance{log: slog.New(slog.DiscardHandler), dir: k, chain: &manifest.Chain{}, device: "dev_1",
		bundle: &apiv1.ConfigBundle{}}
	in.setKeys(bytes.Repeat([]byte{2}, 32), signing)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700) //nolint:errcheck // the cleanup of the test
	in.persist()
	in.setError(nil) // for example a renewal that passed
	if in.Status().LastError == "" {
		t.Error("the status does not show the failed write of the state")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	in.persist()
	if e := in.Status().LastError; e != "" {
		t.Errorf("the error after a write that passed: %s", e)
	}
}
