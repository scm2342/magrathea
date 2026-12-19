package overlayproxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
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
	go p.Serve(l, Port{Backend: "backend:443"})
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

// TestProxyHeader (plan 59 §5): the header of the PROXY protocol version 2 for IPv4 and IPv6; LOCAL for other
// addresses.
func TestProxyHeader(t *testing.T) {
	sig := "\r\n\r\n\x00\r\nQUIT\n"
	for _, tc := range []struct {
		src, dst string
		want     string
	}{
		{"10.87.0.5:51000", "10.87.1.2:443", sig + "\x21\x11\x00\x0c" + "\x0a\x57\x00\x05" + "\x0a\x57\x01\x02" +
			"\xc7\x38" + "\x01\xbb"},
		{"[fd00::5]:51000", "[fd00::1:2]:8443", sig + "\x21\x21\x00\x24" +
			"\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05" +
			"\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x02" + "\xc7\x38" + "\x20\xfb"},
		{"[::ffff:10.87.0.5]:51000", "10.87.1.2:443", sig + "\x21\x11\x00\x0c" + "\x0a\x57\x00\x05" +
			"\x0a\x57\x01\x02" + "\xc7\x38" + "\x01\xbb"},
		{"10.87.0.5:51000", "[fd00::1:2]:443", sig + "\x20\x00\x00\x00"}, // two families: LOCAL
	} {
		src, dst := netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst)
		got := proxyHeader(net.TCPAddrFromAddrPort(src), net.TCPAddrFromAddrPort(dst))
		if string(got) != tc.want {
			t.Errorf("%s -> %s: %x, want %x", tc.src, tc.dst, got, tc.want)
		}
	}
	if got := proxyHeader(pipeAddr{}, pipeAddr{}); string(got) != sig+"\x20\x00\x00\x00" {
		t.Errorf("a pipe: %x", got)
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// TestForwardProxyProtocol (plan 59 §5): with ProxyProtocol, the backend gets the header before the data of the
// client; without it, only the data.
func TestForwardProxyProtocol(t *testing.T) {
	for _, pp := range []bool{true, false} {
		d := pipeDialer{backends: make(chan net.Conn, 1)}
		p := &Forwarder{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dial: d}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go p.Serve(l, Port{Backend: "backend:80", ProxyProtocol: pp})
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("GET /")); err != nil {
			t.Fatal(err)
		}
		b := <-d.backends
		want := []byte("GET /")
		if pp {
			want = append(proxyHeader(c.LocalAddr(), c.RemoteAddr()), want...)
		}
		got := make([]byte, len(want))
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(b, got); err != nil || string(got) != string(want) {
			t.Errorf("proxy protocol %v: %q %v, want %q", pp, got, err, want)
		}
		c.Close()
		l.Close()
	}
}
