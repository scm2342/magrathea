package overlayproxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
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

// TestRecheckCertPath (plan 77 §4.1, ADR-0104 item 8): the proxy of a device service (CallerOf with the table of the
// generation) in the mode certificate. A caller without a row gets the identity of its certificate. After a new
// table with the same identity the connection stays; after a new table with a row of the caller (a reduction: fewer
// groups), the connection closes.
func TestRecheckCertPath(t *testing.T) {
	backends := make(chan net.Conn, 4)
	path := &apiv1.IdentityCertPath{Zone: "home.internal", Audience: []string{"dev", "ops"}, AdmitGroups: []string{"dev"}}
	var table atomic.Pointer[callertable.IdentityTable]
	table.Store(callertable.TableOf("ab", "gitlab", nil).WithCert(callertable.ModeCertificate, path))
	key := []byte("0123456789abcdef0123456789abcdef")
	peer := &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key,
		Groups: []string{"mg:member", "u:anna", "dev", "ops"}, Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
	p := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dial: failDialer{},
		Unix: func(context.Context, uint16) (net.Conn, error) {
			a, b := net.Pipe()
			backends <- b
			return a, nil
		},
		Caller: func(a netip.Addr) *serviceid.Identity { return CallerOf(table.Load(), peer, a, "", "") }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go p.Serve(l, Port{Port: 443, Unix: true})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := <-backends
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	id, err := serviceid.ReadHeader(b)
	if err != nil {
		t.Fatal(err)
	}
	if id.Kind != serviceid.KindDevice || id.Device != "laptop" || id.Login != "anna" ||
		strings.Join(id.Groups, ",") != "dev,ops" {
		t.Fatalf("the identity from the certificate: %+v", id)
	}
	// A new table with the same identity: the connection stays.
	table.Store(callertable.TableOf("ab", "gitlab", nil).WithCert(callertable.ModeCertificate, path))
	p.Recheck()
	buf := make([]byte, 2)
	go func() { _, _ = c.Write([]byte("ok")) }()
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatalf("a connection without a change closed: %v", err)
	}
	// A reduction: the row of the caller without ops.
	table.Store(callertable.TableOf("ab", "gitlab", []*apiv1.ServiceCaller{{Ip4: "127.0.0.1", Kind: "device",
		CertName: peer.Name, Name: "laptop", Login: "anna", Groups: []string{"dev"}, NebulaPubkey: key}}).
		WithCert(callertable.ModeCertificate, path))
	p.Recheck()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("a connection with a reduced identity is open")
	}
}

// TestRecheckEpoch (plan 77 §4.4, ADR-0104 items 5, 8): the start of an identity epoch of a group closes the open
// connection of a keeper whose certificate has no epoch of the entry (its identity loses the group); the connection of
// a keeper with the epoch stays open.
func TestRecheckEpoch(t *testing.T) {
	path := func(epochs ...*apiv1.EpochEntry) *callertable.IdentityTable {
		return callertable.TableOf("ab", "gitlab", nil).WithCert(callertable.ModeCertificate, &apiv1.IdentityCertPath{
			Zone: "home.internal", Audience: []string{"dev", "ops"}, AdmitGroups: []string{"dev"}, Epochs: epochs})
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, c := range []struct {
		name   string
		groups []string
		open   bool
	}{
		{"no epoch", []string{"mg:member", "u:anna", "dev", "ops"}, false},
		{"the epoch of the entry", []string{"mg:member", "u:anna", "dev", "ops", "mg:epoch-4"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			backends := make(chan net.Conn, 4)
			var table atomic.Pointer[callertable.IdentityTable]
			table.Store(path())
			peer := &callertable.PeerCert{Name: "laptop.anna.home.internal", Key: key, Groups: c.groups,
				Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}}
			p := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dial: failDialer{},
				Unix: func(context.Context, uint16) (net.Conn, error) {
					a, b := net.Pipe()
					backends <- b
					return a, nil
				},
				Caller: func(a netip.Addr) *serviceid.Identity { return CallerOf(table.Load(), peer, a, "", "") }}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go p.Serve(l, Port{Port: 443, Unix: true})
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			b := <-backends
			_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
			if id, err := serviceid.ReadHeader(b); err != nil || strings.Join(id.Groups, ",") != "dev,ops" {
				t.Fatalf("the identity before the epoch: %+v %v", id, err)
			}
			// The start of the epoch 4 of ops: the new configuration has the entry.
			table.Store(path(&apiv1.EpochEntry{Group: "ops", Epoch: 4}))
			p.Recheck()
			buf := make([]byte, 2)
			if c.open {
				go func() { _, _ = conn.Write([]byte("ok")) }()
				if _, err := io.ReadFull(b, buf); err != nil {
					t.Fatalf("the connection of a keeper with the epoch closed: %v", err)
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Read(buf); err == nil {
				t.Fatal("the connection of a keeper without the epoch is open")
			}
		})
	}
}
