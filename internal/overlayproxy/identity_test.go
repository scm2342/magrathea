package overlayproxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestForwardIdentity (plan 64 §5, §6): a port with a backend on a unix socket gets the connection from Unix (the
// supervisor connects) and the PROXY header with the TLV of the identity of the caller, also the kind unknown. After a
// new table, a connection whose identity changed closes; a connection whose identity did not change stays.
func TestForwardIdentity(t *testing.T) {
	backends := make(chan net.Conn, 4)
	var mu sync.Mutex
	ids := map[netip.Addr]*serviceid.Identity{}
	set := func(a netip.Addr, id *serviceid.Identity) { mu.Lock(); ids[a] = id; mu.Unlock() }
	unknown := &serviceid.Identity{V: 1, Network: "ab", Service: "gitlab", Kind: serviceid.KindUnknown}
	p := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial: failDialer{},
		Unix: func(_ context.Context, port uint16) (net.Conn, error) {
			if port != 443 {
				return nil, errors.New("another port")
			}
			a, b := net.Pipe()
			backends <- b
			return a, nil
		},
		Caller: func(a netip.Addr) *serviceid.Identity {
			mu.Lock()
			defer mu.Unlock()
			if id := ids[a]; id != nil {
				return id
			}
			return unknown
		}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go p.Serve(l, Port{Port: 443, Unix: true})
	loop := netip.MustParseAddr("127.0.0.1")
	anna := &serviceid.Identity{V: 1, Network: "ab", Service: "gitlab", Kind: serviceid.KindDevice, Device: "laptop",
		Login: "anna", Groups: []string{"dev"}}
	set(loop, anna)
	dial := func() (net.Conn, net.Conn, *serviceid.Identity) {
		t.Helper()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b := <-backends
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		id, err := serviceid.ReadHeader(b)
		if err != nil {
			t.Fatalf("the header: %v", err)
		}
		return c, b, id
	}
	c1, b1, id := dial()
	defer c1.Close()
	if !id.Attributable() || id.Login != "anna" || id.Device != "laptop" || len(id.Groups) != 1 ||
		id.Source.Addr() != loop {
		t.Fatalf("the identity: %+v", id)
	}
	// Data goes through after the header.
	go func() { _, _ = c1.Write([]byte("hi")) }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(b1, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("the data: %q %v", buf, err)
	}
	// A new table without a change: the connection stays.
	p.Recheck()
	go func() { _, _ = c1.Write([]byte("ok")) }()
	if _, err := io.ReadFull(b1, buf); err != nil {
		t.Fatalf("a connection without a change closed: %v", err)
	}
	// A group change: the connection closes.
	set(loop, &serviceid.Identity{V: 1, Network: "ab", Service: "gitlab", Kind: serviceid.KindDevice, Device: "laptop",
		Login: "anna"})
	p.Recheck()
	_ = c1.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("a connection with a changed identity is open")
	}
	// The kind unknown also goes to a unix socket backend (no TLV is never anonymous).
	set(loop, nil)
	c2, _, id := dial()
	defer c2.Close()
	if id.Kind != serviceid.KindUnknown || id.Attributable() {
		t.Errorf("an unknown caller: %+v", id)
	}
}

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("no TCP backend in this test")
}
