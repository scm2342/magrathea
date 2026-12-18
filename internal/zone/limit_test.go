package zone

import (
	"net"
	"testing"
	"time"
)

// TestLimitPerSource (S-429): one source address has at most max TCP connections at the same time; a closed
// connection frees its place.
func TestLimitPerSource(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := LimitPerSource(raw, 2)
	defer l.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	closed := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		ne, timeout := err.(net.Error)
		return err != nil && !(timeout && ne.Timeout())
	}
	a, b, third := dial(), dial(), dial()
	defer a.Close()
	defer b.Close()
	defer third.Close()
	first := <-accepted
	<-accepted
	if !closed(third) {
		t.Fatal("the third connection of one source is open")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	_ = first.Close() // a second close frees nothing more
	again := dial()
	defer again.Close()
	select {
	case c := <-accepted:
		defer c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("no connection after a close")
	}
	if closed(again) {
		t.Error("the connection after a close was closed")
	}
	if c := dial(); !closed(c) {
		t.Error("a third open connection after the close")
	}
}
