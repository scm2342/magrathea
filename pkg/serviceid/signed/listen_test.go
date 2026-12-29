package signed_test

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// TestListen (plan 74 step d, question 635): the listener of the signed header sets the start and, on a loopback
// address, the destination; serviceid.From gives the identity of a valid header; a header that was made before the
// listen, or a connection without a header, closes the connection.
func TestListen(t *testing.T) {
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, v, err := signed.Listen(tl, signedtest.Policy())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if v == nil {
		t.Fatal("no verifier")
	}
	dst := netip.MustParseAddrPort(tl.Addr().String())
	send := func(at time.Time) {
		c, err := net.Dial("tcp", tl.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		src := netip.MustParseAddrPort(c.LocalAddr().String())
		h, err := signedtest.Writer(at).Header(signed.Conn{Caller: signedtest.Caller, Service: signedtest.ServiceAddr,
			Src: src, Dst: dst, Time: at}, signedtest.Identity())
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = c.Write(append(h, "hello"...))
		_, _ = io.Copy(io.Discard, c)
	}
	accept := func() net.Conn {
		t.Helper()
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	go send(time.Now().Add(2 * time.Second)) // a header of the second of the start is refused
	c := accept()
	id, err := serviceid.From(c)
	if err != nil || !id.Attributable() || id.Login != "anna" || id.V != serviceid.Version {
		t.Fatalf("%+v, %v", id, err)
	}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); !ok || a.AddrPort() != signedtest.Caller {
		t.Fatalf("the remote address %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q, %v", buf, err)
	}
	c.Close()

	// A header of a time before the start of the listener.
	go send(time.Now().Add(-20 * time.Second))
	c = accept()
	if _, err := serviceid.From(c); signed.ReasonOf(err) != signed.ReasonBeforeStart || !errors.Is(err,
		serviceid.ErrHeader) {
		t.Fatalf("a header before the start: %v", err)
	}
	c.Close()
}

// TestListenRefuses: the listener needs a valid policy.
func TestListenRefuses(t *testing.T) {
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	p := signedtest.Policy()
	p.Service = ""
	if _, _, err := signed.Listen(tl, p); err == nil {
		t.Fatal("a policy without the service")
	}
}
