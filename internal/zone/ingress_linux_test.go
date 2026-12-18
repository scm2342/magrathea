package zone

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// TestS291IngressInterface (SR-2026-12-13): on Linux the UDP socket of the stub takes only the packets that came in
// on the Nebula interface or on loopback (the host itself). With a loose rp_filter a host of the local network can
// send a query with a spoofed overlay source to the overlay address; it comes in on another interface and the stub
// drops it. The lookup of the test makes loopback look like such an interface.
func TestS291IngressInterface(t *testing.T) {
	for _, c := range []struct {
		name   string
		lookup func(int) (string, bool, error)
		want   bool
	}{
		{"loopback", ifaceByIndex, true},
		{"the Nebula interface", func(int) (string, bool, error) { return "mg0", false, nil }, true},
		{"another interface", func(int) (string, bool, error) { return "eth0", false, nil }, false},
		{"an unknown interface", func(int) (string, bool, error) { return "", false, errors.New("gone") }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			conn, err := newIngressConn(pc, func() string { return "mg0" }, c.lookup)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			cl, err := net.Dial("udp", pc.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			if _, err := cl.Write([]byte("query")); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			b := make([]byte, 64)
			n, from, err := conn.ReadFrom(b)
			switch {
			case c.want && err != nil:
				t.Fatalf("dropped: %v", err)
			case c.want && (string(b[:n]) != "query" || from.(*net.UDPAddr).Port != cl.LocalAddr().(*net.UDPAddr).Port):
				t.Fatalf("read %q from %v", b[:n], from)
			case !c.want && !errors.Is(err, os.ErrDeadlineExceeded):
				t.Fatalf("not dropped: %q, %v", b[:n], err)
			}
		})
	}
}
