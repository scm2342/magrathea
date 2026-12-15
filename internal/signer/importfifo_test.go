//go:build unix

package signer

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestImportFifo (S-369, SR-2026-12-15b): the server user owns the key directory of the node; a FIFO with the name of a
// key file must not block the import (root runs it before each start of the signer, and the supervisor of the BSDs
// waits for it). Import refuses each file that is not a regular file, at once.
func TestImportFifo(t *testing.T) {
	from := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(from, "node.key"), 0o600); err != nil {
		t.Skip("no FIFO:", err)
	}
	wrap := make([]byte, 32)
	_, _ = rand.Read(wrap)
	store, err := keystoreNew(t.TempDir(), wrap)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := Import(from, store); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("imported a FIFO")
		}
	case <-time.After(3 * time.Second):
		// Unblock the reader, so that the test ends.
		f, _ := os.OpenFile(filepath.Join(from, "node.key"), os.O_WRONLY, 0)
		if f != nil {
			f.Close()
		}
		t.Fatal("the import blocks on a FIFO")
	}
}
