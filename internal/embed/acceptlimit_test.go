package embed

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/callertable"
)

// TestAcceptLimit (S-629): the connections that the application did not accept yet count in the limit of the open
// connections. With a limit of 2 and no Accept, the third and later connections end at once; Accept then gives the
// two that wait, and a closed connection frees its place.
func TestAcceptLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in := &Instance{log: slog.New(slog.DiscardHandler), conns: map[*conn]bool{}, running: make(chan struct{}),
		cfg: Config{MaxConns: 2}, peerCert: func(netip.Addr) *callertable.PeerCert { return nil }}
	l, err := in.Listen(443)
	if err != nil {
		t.Fatal(err)
	}
	l.started(ln, nil)
	defer l.Close()
	var clients []net.Conn
	for range 5 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	// Without Accept: three connections end (the client reads EOF), two wait.
	ended := 0
	for _, c := range clients {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == io.EOF {
			ended++
		}
	}
	in.mu.Lock()
	open := in.nconns
	in.mu.Unlock()
	if ended != 3 || open != 2 {
		t.Fatalf("%d connections ended, %d open; want 3 and 2", ended, open)
	}
	a, _, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	if _, _, err := l.Accept(); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, _, err := l.Accept(); err != nil {
		t.Errorf("a new connection after a close: %v", err)
	}
}
