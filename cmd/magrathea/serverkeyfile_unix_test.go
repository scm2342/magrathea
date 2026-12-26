//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestWriteOwnedKeyOwnerBeforeName (SR-2026-12-26b, S-575): the owner of a new wrapping key is set on the descriptor
// while the name does not exist yet; no change of the owner by name after the rename (a user of the folder could put a
// link to a file of root there).
func TestWriteOwnedKeyOwnerBeforeName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nebula-key")
	var calls int
	old := chownKey
	t.Cleanup(func() { chownKey = old })
	chownKey = func(f *os.File, uid, gid int) error {
		calls++
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("the name exists at the change of the owner: %v", err)
		}
		if uid != os.Getuid() || gid != os.Getgid() {
			t.Errorf("owner %d:%d", uid, gid)
		}
		return nil
	}
	key := make([]byte, 32)
	key[0] = 7
	if err := writeOwnedKey(path, key, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil || calls != 1 || fi.Mode().Perm() != 0o600 || fi.Size() != 32 {
		t.Fatalf("calls %d, %v %v", calls, fi, err)
	}
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Errorf("temporary files stay: %v", es)
	}
}

// TestReadWrappingKeyHostile (S-575): root reads nebula-key without a block on a FIFO and without a link.
func TestReadWrappingKeyHostile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readWrappingKey(good); err != nil || len(b) != 32 {
		t.Fatalf("a good key: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo, short, dir} {
		done := make(chan error, 1)
		go func() { _, err := readWrappingKey(p); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: accepted", p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the read blocks", p)
		}
	}
}
