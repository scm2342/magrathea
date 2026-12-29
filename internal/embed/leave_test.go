//go:build unix

package embed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

// TestLeaveRemovesBeforeUnlock (S-640, SR-2026-12-29): after a leave, the instance deletes the state file while it
// has the lock of the key directory: a second process that takes the lock does not find the keys of the old device.
func TestLeaveRemovesBeforeUnlock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	k, err := openKeyDir(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, signing, _ := ed25519.GenerateKey(rand.Reader)
	if err := k.save(&state{Version: 1, DeviceID: "dev_1", NebulaKey: bytes.Repeat([]byte{2}, 32),
		SigningKey: signing.Seed()}); err != nil {
		t.Fatal(err)
	}
	unlock := k.unlock
	var atUnlock error
	k.unlock = func() {
		_, atUnlock = os.Stat(filepath.Join(dir, stateFile))
		unlock()
	}
	done := make(chan struct{})
	close(done)
	in := &Instance{log: slog.New(slog.DiscardHandler), dir: k, conns: map[*conn]bool{}, done: done, cancel: func() {}}
	if err := in.left(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(atUnlock, os.ErrNotExist) {
		t.Errorf("the state file at the release of the lock: %v (want: deleted)", atUnlock)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state file after the leave: %v", err)
	}
}
