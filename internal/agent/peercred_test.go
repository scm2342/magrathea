//go:build linux || darwin || openbsd || freebsd

package agent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// TestPeerCred: the agent learns the process and the user of a caller from the kernel (SO_PEERCRED on Linux,
// LOCAL_PEERCRED and LOCAL_PEERPID on macOS, plan 51 §2; SO_PEERCRED of OpenBSD and LOCAL_PEERCRED of FreeBSD, plan 57
// §4.1). Here the caller is the test itself.
func TestPeerCred(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pid, uid, err := peerCred(c)
	if err != nil {
		t.Fatal(err)
	}
	if int(pid) != os.Getpid() || int(uid) != os.Getuid() {
		t.Fatalf("peerCred = pid %d uid %d, want pid %d uid %d", pid, uid, os.Getpid(), os.Getuid())
	}
}
