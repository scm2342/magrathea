//go:build unix

package embed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeyDir (plan 73 §4, DR-15): a directory of another user or with bits for others is refused; a second process
// does not get the lock; the state file has the mode 0600, and with a wrapping key it is encrypted.
func TestKeyDir(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := openKeyDir(open, nil); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a directory with bits for others: %v", err)
	}
	if _, err := openKeyDir("relative", nil); err == nil {
		t.Error("a relative path")
	}
	dir := filepath.Join(base, "keys") // made by openKeyDir
	k, err := openKeyDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the mode of the new directory: %v %v", fi.Mode(), err)
	}
	if _, err := openKeyDir(dir, nil); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Errorf("the lock: %v", err)
	}
	if st, err := k.load(); st != nil || err != nil {
		t.Errorf("an empty directory: %v %v", st, err)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	st := &state{Version: 1, Fingerprint: []byte{1}, DeviceID: "dev_1", NebulaKey: bytes.Repeat([]byte{2}, 32),
		SigningKey: signing.Seed()}
	if err := k.save(st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, stateFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode of the state file: %v %v", fi.Mode(), err)
	}
	if got, err := k.load(); err != nil || got.DeviceID != "dev_1" {
		t.Errorf("load: %v %v", got, err)
	}
	k.close()

	// Encrypted: the file does not show the keys, and it opens only with the wrapping key.
	wrap := bytes.Repeat([]byte{7}, 32)
	enc := filepath.Join(base, "enc")
	k, err = openKeyDir(enc, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.save(st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(enc, stateFile))
	if bytes.Contains(raw, []byte("dev_1")) || k.protection() != KeysEncrypted {
		t.Error("the state file is not encrypted")
	}
	k.close()
	other, err := openKeyDir(enc, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.load(); err == nil {
		t.Error("the state opened with another wrapping key")
	}
	other.close()
}
