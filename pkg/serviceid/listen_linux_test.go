package serviceid

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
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

// TestDeadlineKept (S-477, SR-2026-12-22): a read deadline that the backend sets before its first Read still applies
// after the header: the read of the header does not clear it.
func TestDeadlineKept(t *testing.T) {
	l, path := listen(t, os.Getuid())
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		h, _ := Header(src, dst, device())
		_, _ = c.Write(h)
		select { // a caller that sends nothing after the header (at most 5 s: else a failure blocks the test)
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("the read after %v: %v (want the deadline of the backend)", time.Since(start), err)
	}
	if id, err := From(c); err != nil || id.Login != "anna" {
		t.Fatalf("From: %+v, %v", id, err)
	}
	// A deadline of the backend that ends before the header: the read ends at that deadline, not after
	// HeaderTimeout.
	c2done := make(chan struct{})
	defer close(c2done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		<-c2done
	}()
	c2, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(100 * time.Millisecond))
	start = time.Now()
	if _, err := c2.Read(make([]byte, 1)); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("the read without a header after %v: %v", time.Since(start), err)
	}
}
