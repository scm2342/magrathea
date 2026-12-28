package overlayproxy

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// TestForwardSigned (plan 66 §4, §5, ADR-0097): the third mode of the forwarder. A port with a TCP backend and the
// signed identity sends the header with the TLV 0xE0 of the version 2 and the signature 0xE1 of the statement of the
// proxy; the verifier of the backend accepts it with the remote address of the connection. The kind unknown is signed
// too. After a new table, a connection whose identity changed closes. Without a statement, the backend gets the
// header without an identity, and the verifier refuses it.
func TestForwardSigned(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	var mu sync.Mutex
	ids := map[netip.Addr]*serviceid.Identity{}
	set := func(a netip.Addr, id *serviceid.Identity) { mu.Lock(); ids[a] = id; mu.Unlock() }
	unknown := &serviceid.Identity{V: serviceid.Version, Network: signed.TestNetwork, Service: signedtest.Service,
		Kind: serviceid.KindUnknown}
	var writer *signed.Writer
	f := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Caller: func(a netip.Addr) *serviceid.Identity {
			mu.Lock()
			defer mu.Unlock()
			if id := ids[a]; id != nil {
				return id
			}
			return unknown
		},
		Writer: func() *signed.Writer { mu.Lock(); defer mu.Unlock(); return writer }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go f.Serve(l, Port{Port: 443, Backend: backend.Addr().String(), Signed: true})
	// The proxy of the test is on the loopback address: the verifier needs the start and the destination.
	policy := signedtest.Policy()
	policy.Start = time.Now().Add(-2 * time.Second)
	policy.Destinations = []netip.AddrPort{netip.MustParseAddrPort(backend.Addr().String())}
	v, err := signed.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	dial := func() (net.Conn, net.Conn, *serviceid.Identity, error) {
		t.Helper()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		var b net.Conn
		select {
		case b = <-conns:
		case <-time.After(5 * time.Second):
			t.Fatal("no connection to the backend")
		}
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		id, err := v.ReadHeader(b, netip.MustParseAddrPort(b.RemoteAddr().String()))
		return c, b, id, err
	}

	// No statement yet: the header has only the addresses; the verifier refuses it.
	c0, _, _, err := dial()
	c0.Close()
	if err == nil {
		t.Fatal("without a statement: the verifier accepted the header")
	}

	mu.Lock()
	writer = signedtest.Writer(time.Now())
	mu.Unlock()
	loop := netip.MustParseAddr("127.0.0.1")
	anna := &serviceid.Identity{V: serviceid.Version, Network: signed.TestNetwork, Service: signedtest.Service,
		Kind: serviceid.KindDevice, Device: "laptop", Login: "anna", Groups: []string{"dev"}}
	set(loop, anna)
	c1, b1, id, err := dial()
	if err != nil {
		t.Fatalf("the signed header: %v", err)
	}
	defer c1.Close()
	if !id.Attributable() || id.V != serviceid.VersionSigned || id.Login != "anna" || id.Device != "laptop" ||
		id.Source.Addr() != loop {
		t.Fatalf("the identity: %+v", id)
	}
	go func() { _, _ = c1.Write([]byte("hi")) }()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(b1, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("the data: %q %v", buf, err)
	}
	// A new table without a change: the connection stays; a group change closes it.
	f.Recheck()
	go func() { _, _ = c1.Write([]byte("ok")) }()
	if _, err := io.ReadFull(b1, buf); err != nil {
		t.Fatalf("a connection without a change closed: %v", err)
	}
	set(loop, &serviceid.Identity{V: serviceid.Version, Network: signed.TestNetwork, Service: signedtest.Service,
		Kind: serviceid.KindDevice, Device: "laptop", Login: "anna"})
	f.Recheck()
	_ = c1.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c1.Read(buf); err == nil {
		t.Fatal("a connection with a changed identity is open")
	}

	// The kind unknown is signed too.
	set(loop, nil)
	c2, _, id, err := dial()
	if err != nil {
		t.Fatalf("an unknown caller: %v", err)
	}
	defer c2.Close()
	if id.Kind != serviceid.KindUnknown || id.Attributable() {
		t.Errorf("an unknown caller: %+v", id)
	}
}

// TestForwardSignedWarning (S-531): a port with Signed and without a statement logs at most one warning in a minute
// (with the number of the connections), not one for each connection; without the identity (IdentityOn false: only the
// annotation of the PROXY protocol), no warning.
func TestForwardSignedWarning(t *testing.T) {
	for _, on := range []bool{false, true} {
		var log syncBuf
		f := &Forwarder{Log: slog.New(slog.NewTextHandler(&log, nil)),
			Caller:     func(netip.Addr) *serviceid.Identity { return &serviceid.Identity{} },
			Writer:     func() *signed.Writer { return nil },
			IdentityOn: func() bool { return on }}
		backend, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer backend.Close()
		got := make(chan struct{}, 100)
		go func() {
			for {
				c, err := backend.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(io.Discard, c); c.Close(); got <- struct{}{} }()
			}
		}()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go f.Serve(l, Port{Port: 443, Backend: backend.Addr().String(), Signed: true})
		for range 20 {
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			select {
			case <-got:
			case <-time.After(5 * time.Second):
				t.Fatal("no connection to the backend")
			}
		}
		n := strings.Count(log.String(), "statement")
		if want := map[bool]int{false: 0, true: 1}[on]; n != want {
			t.Errorf("identity on %v: %d warnings of the statement, want %d:\n%s", on, n, want, log.String())
		}
	}
}

// syncBuf is a buffer for a log of several goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }

func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// TestForwardSignedService (plan 71 §4): a service of a device has the name of its host in the signed header (also for
// the kind unknown), and a backend on the loopback address checks the destination and the start (plan 71 §6a). The
// caller of the forwarder keeps the label: a unix socket backend gets it.
func TestForwardSignedService(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	label := &serviceid.Identity{V: serviceid.Version, Network: signed.TestNetwork, Service: "web",
		Kind: serviceid.KindUnknown}
	name := signedtest.Service
	f := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Caller:        func(netip.Addr) *serviceid.Identity { return label },
		Writer:        func() *signed.Writer { return signedtest.Writer(time.Now()) },
		SignedService: func() string { return name }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go f.Serve(l, Port{Port: 443, Backend: backend.Addr().String(), Signed: true})
	p := signedtest.Policy()
	p.Destinations = []netip.AddrPort{netip.MustParseAddrPort(backend.Addr().String())}
	p.Start = time.Now().Add(-5 * time.Second)
	v, err := signed.New(p)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (*serviceid.Identity, error) {
		t.Helper()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		b, err := backend.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		return v.ReadHeader(b, netip.MustParseAddrPort(b.RemoteAddr().String()))
	}
	if id, err := read(); err != nil || id.Service != signedtest.Service || id.Kind != serviceid.KindUnknown {
		t.Errorf("the signed name of the host: %+v %v", id, err)
	}
	if label.Service != "web" {
		t.Error("the identity of the caller changed")
	}
	name = ""
	if _, err := read(); err == nil {
		t.Error("the verifier accepted the label")
	}
}
