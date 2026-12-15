//go:build openbsd || freebsd

package hostdns

import (
	"net"
	"os"
	"slices"
	"testing"
)

// TestBSDHolders (plan 57 step f, S-181): the users of the stub port come from fstat (OpenBSD) or sockstat (FreeBSD):
// a socket of this test is a socket of its user.
func TestBSDHolders(t *testing.T) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	uids, err := bsdHolders("127.0.0.1", port)
	if err != nil || !slices.Contains(uids, uint32(os.Getuid())) { //nolint:gosec // the UID of the test user
		t.Errorf("the holders of the port %d: %v %v", port, uids, err)
	}
	if uids, err := bsdHolders("127.0.0.2", port); err != nil || len(uids) != 0 {
		t.Errorf("another address: %v %v", uids, err)
	}
	if _, err := unboundControl(); err != nil {
		t.Errorf("no unbound-control: %v", err)
	}
}
