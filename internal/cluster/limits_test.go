package cluster

import (
	"net"
	"testing"
	"time"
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
// handshakes in progress and at most maxConnsPerSource open connections; the next connection closes at once.
func TestSourceLimits(t *testing.T) {
	defer func(h, c int) { maxHandshakesPerSource, maxConnsPerSource = h, c }(maxHandshakesPerSource, maxConnsPerSource)
	maxHandshakesPerSource, maxConnsPerSource = 3, 5
	_, _ = node(t, nil, "nod_1")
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
	for i, c := range slow {
		if closedSoon(c, 100*time.Millisecond) {
			t.Fatalf("handshake %d closed", i)
		}
	}
	if !closedSoon(dial(), 2*time.Second) {
		t.Fatal("a fourth handshake in progress of the same source is not refused")
	}
	// After the end of a handshake (here: the connection closes), a new one is possible.
	slow[0].Close()
	time.Sleep(200 * time.Millisecond)
	if closedSoon(dial(), 300*time.Millisecond) {
		t.Fatal("a handshake after a free slot is refused")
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
