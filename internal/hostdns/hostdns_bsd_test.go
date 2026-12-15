//go:build openbsd || freebsd

package hostdns

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
)

// TestBSDHolders (plan 57 step f, S-181): the users of the stub port come from fstat (OpenBSD) or sockstat (FreeBSD)
// and ps: a socket of this test is a socket of its user. As root also on a long IPv6 address (sockstat cuts the
// column of the address without -w).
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
	if os.Geteuid() != 0 {
		return
	}
	const long = "fd85:c02c:a368:1234:5678:9abc:def0:1"
	if out, err := exec.Command("ifconfig", "lo0", "inet6", long, "prefixlen", "128", "alias").CombinedOutput(); err != nil {
		t.Fatalf("ifconfig: %v %s", err, out)
	}
	defer func() { _ = exec.Command("ifconfig", "lo0", "inet6", long, "-alias").Run() }()
	c6, err := net.ListenPacket("udp6", net.JoinHostPort(long, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer c6.Close()
	port6 := c6.LocalAddr().(*net.UDPAddr).Port
	if uids, err := bsdHolders(long, port6); err != nil || !slices.Contains(uids, 0) {
		t.Errorf("the holders of [%s]:%d: %v %v", long, port6, uids, err)
	}
}
