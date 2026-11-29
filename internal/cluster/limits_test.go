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
