package signed

import (
	"net"
	"net/netip"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// Listen gives the TCP listener l the Accept of serviceid.Listen for the signed header (plan 74 step d, question 635).
// It sets p.Start to the time of the call when p has none (call it after the listen), and on a loopback address
// without p.Destinations it sets the address of l as the destination, as the sidecar does. Accept returns a
// *serviceid.Conn: the first Read, RemoteAddr or serviceid.From reads and verifies the header with the time limit of
// the header; a header that is not valid closes the connection. The verifier is for SetChain.
func Listen(l net.Listener, p Policy) (net.Listener, *Verifier, error) {
	if p.Start.IsZero() {
		p.Start = time.Now()
	}
	if a, err := netip.ParseAddrPort(l.Addr().String()); err == nil && len(p.Destinations) == 0 &&
		a.Addr().Unmap().IsLoopback() {
		p.Destinations = []netip.AddrPort{netip.AddrPortFrom(a.Addr().Unmap(), a.Port())}
	}
	v, err := New(p)
	if err != nil {
		return nil, nil, err
	}
	return &listener{Listener: l, v: v}, v, nil
}

type listener struct {
	net.Listener
	v *Verifier
}

// Accept returns the next connection; the read of its header comes at its first use.
func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return serviceid.WrapConn(c, func(nc net.Conn) (*serviceid.Identity, error) {
		remote, err := netip.ParseAddrPort(nc.RemoteAddr().String())
		if err != nil {
			return nil, fail(ReasonBadHeader, "the remote address %v", nc.RemoteAddr())
		}
		return l.v.ReadHeader(nc, netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port()))
	}), nil
}
