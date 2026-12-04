package gui

import (
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestListenAvoidsTakenIPv6 (S-109): when another process holds [::1] on the port of 127.0.0.1, a browser can resolve
// localhost to ::1 and get the page of the other process, with the secret in the fragment. Listen takes another port.
func TestListenAvoidsTakenIPv6(t *testing.T) {
	held, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer held.Close()
	taken := held.Addr().(*net.TCPAddr).Port
	calls := 0
	old := listen
	listen = func(network, address string) (net.Listener, error) {
		if address == "127.0.0.1:0" {
			calls++
			if calls == 1 { // the first random port is the port that the other process holds on ::1
				return net.Listen(network, "127.0.0.1:"+strconv.Itoa(taken))
			}
		}
		return net.Listen(network, address)
	}
	t.Cleanup(func() { listen = old })

	s, err := New(&fake{now: time.Now}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		defer l.Close()
	}
	if s.port == taken {
		t.Fatalf("the GUI uses port %d, and another process holds [::1]:%d", taken, taken)
	}
	if len(ls) != 2 {
		t.Fatalf("%d listeners, want 127.0.0.1 and [::1]", len(ls))
	}
	for _, l := range ls {
		if p := l.Addr().(*net.TCPAddr).Port; p != s.port {
			t.Fatalf("listener %v, want port %d", l.Addr(), s.port)
		}
	}
}

// TestListenWithoutIPv6 (S-109): a host without the IPv6 loopback continues with 127.0.0.1 only.
func TestListenWithoutIPv6(t *testing.T) {
	old := listen
	listen = func(network, address string) (net.Listener, error) {
		if address != "127.0.0.1:0" {
			return nil, &net.OpError{Op: "listen", Net: network, Err: syscall.EADDRNOTAVAIL}
		}
		return net.Listen(network, address)
	}
	t.Cleanup(func() { listen = old })
	s, err := New(&fake{now: time.Now}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		defer l.Close()
	}
	if len(ls) != 1 {
		t.Fatalf("%d listeners, want 127.0.0.1 only", len(ls))
	}
}

