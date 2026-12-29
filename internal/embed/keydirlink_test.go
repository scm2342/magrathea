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

// TestKeyDirLinks (S-638, SR-2026-12-29): the library does not follow a link at the lock or at the state file, and it
// refuses a state file that is not a regular file or that other users can open.
func TestKeyDirLinks(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(base, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(locked, lockFile)); err != nil {
		t.Fatal(err)
	}
	if k, err := openKeyDir(locked, nil); err == nil {
		k.close()
		t.Error("the lock follows a link")
	}

	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	st := &state{Version: 1, Fingerprint: []byte{1}, DeviceID: "dev_1", NebulaKey: bytes.Repeat([]byte{2}, 32),
		SigningKey: signing.Seed()}
	for _, wrap := range [][]byte{nil, bytes.Repeat([]byte{7}, 32)} {
		src := filepath.Join(base, "src")
		_ = os.RemoveAll(src)
		k, err := openKeyDir(src, wrap)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.save(st); err != nil {
			t.Fatal(err)
		}
		k.close()
		dir := filepath.Join(base, "dir")
		_ = os.RemoveAll(dir)
		k, err = openKeyDir(dir, wrap)
		if err != nil {
			t.Fatal(err)
		}
		state := filepath.Join(dir, stateFile)
		if err := os.Symlink(filepath.Join(src, stateFile), state); err != nil {
			t.Fatal(err)
		}
		if got, err := k.load(); err == nil {
			t.Errorf("the state file follows a link (wrapped %v): %v", wrap != nil, got)
		}
		_ = os.Remove(state)
		raw, _ := os.ReadFile(filepath.Join(src, stateFile))
		if err := os.WriteFile(state, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(state, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := k.load(); err == nil || !strings.Contains(err.Error(), "other users") {
			t.Errorf("a state file with bits for others (wrapped %v): %v", wrap != nil, err)
		}
		_ = os.Remove(state)
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := k.load(); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("a directory as the state file (wrapped %v): %v", wrap != nil, err)
		}
		k.close()
	}
}
