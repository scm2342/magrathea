package cluster

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/tlspin"
)

// closedSoon reports whether the server closes the connection within d (a read gets EOF or an error).
func closedSoon(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return err != nil
}

// TestSourceLimits (S-04 of the review of 2026-11-29): one source address has at most maxHandshakesPerSource TLS
// handshakes in progress; a further connection waits for a free slot (a burst of a client, or of many devices behind
// one NAT, must not fail), and closes when none is free within handshakeWait.
func TestSourceLimits(t *testing.T) {
	defer func(h, c int, w time.Duration) { maxHandshakesPerSource, maxConnsPerSource, handshakeWait = h, c, w }(
		maxHandshakesPerSource, maxConnsPerSource, handshakeWait)
	maxHandshakesPerSource, maxConnsPerSource, handshakeWait = 3, 50, 700*time.Millisecond
	m, _ := node(t, staticPeers{}, "nod_x")
	addr := m.http.addr.String()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// Three connections that never send a ClientHello: the handshakes stay in progress.
	var slow []net.Conn
	for range 3 {
		slow = append(slow, dial())
	}
	time.Sleep(200 * time.Millisecond)
	// A fourth one waits, and closes after handshakeWait without a free slot.
	start := time.Now()
	if !closedSoon(dial(), 3*time.Second) {
		t.Fatal("a fourth handshake in progress of the same source is not refused")
	}
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Errorf("the fourth connection closed after %v, want after it waited for a slot", d)
	}
	// A fifth one gets the slot that becomes free while it waits.
	fifth := dial()
	time.Sleep(200 * time.Millisecond)
	slow[0].Close()
	if closedSoon(fifth, time.Second) {
		t.Fatal("a connection that waits gets no free slot")
	}
}

// TestSourceConnLimit: at most maxConnsPerSource open connections of one source address.
func TestSourceConnLimit(t *testing.T) {
	defer func(h, c int) { maxHandshakesPerSource, maxConnsPerSource = h, c }(maxHandshakesPerSource, maxConnsPerSource)
	maxHandshakesPerSource, maxConnsPerSource = 100, 4
	m, _ := node(t, staticPeers{}, "nod_x")
	addr := m.http.addr.String()
	for i := range 4 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if closedSoon(c, 100*time.Millisecond) {
			t.Fatalf("connection %d closed", i)
		}
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !closedSoon(c, 2*time.Second) {
		t.Fatal("a fifth open connection of the same source is not refused")
	}
}

// TestSourceOf (S-589): the source of an IPv6 address is its /64 (one host usually has a full /64), of an IPv4
// address (also IPv4-mapped) the address.
func TestSourceOf(t *testing.T) {
	addr := func(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
	a, b := sourceOf(addr("[2001:db8:1:2::1]:1000")), sourceOf(addr("[2001:db8:1:2:ffff::9]:2000"))
	if a != b {
		t.Errorf("two addresses of one /64 are two sources: %s, %s", a, b)
	}
	if c := sourceOf(addr("[2001:db8:1:3::1]:1000")); c == a {
		t.Errorf("two /64 networks are one source: %s", c)
	}
	if a, b := sourceOf(addr("192.0.2.1:1")), sourceOf(addr("[::ffff:192.0.2.1]:2")); a != b {
		t.Errorf("an IPv4 address and its mapped form are two sources: %s, %s", a, b)
	}
	if a, b := sourceOf(addr("192.0.2.1:1")), sourceOf(addr("192.0.2.2:1")); a == b {
		t.Errorf("two IPv4 addresses are one source: %s", a)
	}
}

// TestTotalConnLimit (S-589): at the limit of the open connections of all sources, a new connection of the API closes
// after its handshake, but a node of the manifest still gets its connection (else the quorum stops), and the
// connections of the nodes do not count.
func TestTotalConnLimit(t *testing.T) {
	defer func(n, r int) { maxConns, reservedConns = n, r }(maxConns, reservedConns)
	maxConns, reservedConns = 3, 4
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, cert2 := node(t, p, "nod_2")
	go func() { _ = m1.ServeHTTP(&http.Server{Handler: http.NotFoundHandler()}) }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m1.ServeForward(ctx, func(context.Context, []byte) Result { return Result{Index: 7} })
	cfg := tlspin.ClientConfig([][]byte{[]byte(p["nod_1"][0])})
	cfg.NextProtos = append([]string{"http/1.1"}, cfg.NextProtos...)
	dial := func() net.Conn {
		c, err := tls.Dial("tcp", p["nod_1"][1], cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// The connections of a node come first: they do not use the limit of the clients.
	d := &Dialer{Cert: cert2, Peers: p}
	for range 3 {
		c, err := d.Dial(ctx, "nod_1", ALPNRaft)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	for i := range 3 {
		if closedSoon(dial(), 200*time.Millisecond) {
			t.Fatalf("connection %d of a client closed", i)
		}
	}
	if !closedSoon(dial(), 2*time.Second) {
		t.Fatal("a connection above the limit of all sources stays open")
	}
	if r, err := d.Forward(ctx, "nod_1", []byte("x")); err != nil || r.Index != 7 {
		t.Fatalf("a node of the manifest gets no connection at the limit: %+v, %v", r, err)
	}
}

// dialFrom opens a TCP connection without a TLS handshake from a loopback address.
func dialFrom(t *testing.T, from, to string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := d.Dial("tcp", to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestReserveWithoutHandshake (S-608): clients that open connections and send nothing do not take the reserve of the
// nodes: a full reserve closes a connection of the source that has the most of them.
func TestReserveWithoutHandshake(t *testing.T) {
	defer func(n, r int) { maxConns, reservedConns = n, r }(maxConns, reservedConns)
	maxConns, reservedConns = 3, 2
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, cert2 := node(t, p, "nod_2")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go m1.ServeForward(ctx, func(context.Context, []byte) Result { return Result{Index: 7} })
	for range 8 {
		dialFrom(t, "127.0.0.1", p["nod_1"][1])
	}
	time.Sleep(200 * time.Millisecond)
	d := &Dialer{Cert: cert2, Peers: p}
	for range 3 {
		if r, err := d.Forward(ctx, "nod_1", []byte("x")); err != nil || r.Index != 7 {
			t.Fatalf("a node of the manifest gets no connection while clients hold the reserve: %+v, %v", r, err)
		}
	}
}

// TestReserveNoSlot (S-608): the handshake slots of the clients are all in use: a connection of the reserve does not
// wait for one.
func TestReserveNoSlot(t *testing.T) {
	defer func(n, h int) { maxConns, maxHandshakes = n, h }(maxConns, maxHandshakes)
	maxConns, maxHandshakes = 2, 2
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	_, cert2 := node(t, p, "nod_2")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go m1.ServeForward(ctx, func(context.Context, []byte) Result { return Result{Index: 7} })
	for range 2 {
		dialFrom(t, "127.0.0.1", p["nod_1"][1])
	}
	time.Sleep(200 * time.Millisecond)
	d := &Dialer{Cert: cert2, Peers: p}
	if r, err := d.Forward(ctx, "nod_1", []byte("x")); err != nil || r.Index != 7 {
		t.Fatalf("a node waits for a handshake slot of the clients: %+v, %v", r, err)
	}
}

// TestReserveVictim (S-608): the source with the most connections in the reserve loses its oldest one; with equal
// numbers, the oldest of all.
func TestReserveVictim(t *testing.T) {
	s := newSourceLimits()
	add := func(src string) *countedConn {
		c := &countedConn{s: s, src: src, over: true}
		s.reserve = append(s.reserve, c)
		return c
	}
	node := add("node")
	a1 := add("a")
	b1 := add("b")
	add("a")
	if v := s.victim(); v != a1 {
		t.Errorf("the victim is of %s, want the oldest of a", v.src)
	}
	add("b")
	add("b")
	if v := s.victim(); v != b1 {
		t.Errorf("the victim is of %s, want the oldest of b", v.src)
	}
	s.reserve = s.reserve[:1]
	add("c")
	if v := s.victim(); v != node {
		t.Errorf("the victim is of %s, want the oldest of all", v.src)
	}
}

// TestOverlayConnLimit (S-608): the connections from the internet do not use the limit of the overlay.
func TestOverlayConnLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("127.0.0.2 is an address of the host only on Linux")
	}
	defer func(n int) { maxConns = n }(maxConns)
	maxConns = 2
	p := staticPeers{}
	m1, _ := node(t, p, "nod_1")
	m1.SetOverlay(func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.2") })
	go func() { _ = m1.ServeHTTP(&http.Server{Handler: http.NotFoundHandler()}) }()
	for range 4 {
		dialFrom(t, "127.0.0.1", p["nod_1"][1])
	}
	time.Sleep(200 * time.Millisecond)
	cfg := tlspin.ClientConfig([][]byte{[]byte(p["nod_1"][0])})
	cfg.NextProtos = append([]string{"http/1.1"}, cfg.NextProtos...)
	for i := range 3 {
		c := tls.Client(dialFrom(t, "127.0.0.2", p["nod_1"][1]), cfg)
		err := c.Handshake()
		if closed := err != nil || closedSoon(c, 300*time.Millisecond); closed != (i == 2) {
			t.Errorf("connection %d of the overlay: closed %v (%v)", i, closed, err)
		}
	}
}
