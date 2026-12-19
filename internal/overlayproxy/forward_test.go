package overlayproxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// pipeDialer returns the client end of a new pipe for each dial; the server ends go to the channel.
type pipeDialer struct{ backends chan net.Conn }

func (d pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	d.backends <- b
	return a, nil
}

// TestForwardLimits (S-339 of SR-2026-12-15): a connection without data in both directions for the idle time ends; a
// connection over the limit of open connections of the proxy ends at once.
func TestForwardLimits(t *testing.T) {
	d := pipeDialer{backends: make(chan net.Conn, 4)}
	p := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dial: d, Idle: 200 * time.Millisecond, MaxConns: 1}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go p.Serve(l, "backend:443")
	c1, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	b1 := <-d.backends
	// Data keeps the connection open past the idle time.
	go func() { _, _ = io.Copy(b1, b1) }() // the backend echoes
	for range 4 {
		time.Sleep(100 * time.Millisecond)
		if _, err := c1.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1)
		if _, err := io.ReadFull(c1, buf); err != nil {
			t.Fatalf("an active connection ended: %v", err)
		}
	}
	// A second connection over the limit: closed at once, no backend.
	c2, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Error("a connection over the limit got data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("a connection over the limit stays open")
	}
	// No data: the first connection ends after the idle time.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Error("data on an idle connection")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("an idle connection stays open")
	}
}
