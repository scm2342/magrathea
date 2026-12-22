package serviceid

import (
	"os"
	"syscall"
	"testing"
)

// TestListenMode (S-476, SR-2026-12-22): the supervisor of the proxies has another uid than the backend, and a
// connect needs the write permission on the socket file. With the usual umask 022, Listen still makes a socket
// that each user can connect to: the check of the uid in Accept is the control.
func TestListenMode(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	_, path := listen(t, os.Getuid())
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("the mode of the socket: %s, want 0666", fi.Mode().Perm())
	}
}
