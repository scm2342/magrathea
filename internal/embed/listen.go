package embed

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// Listener accepts the connections of one TCP port of the overlay.
type Listener struct {
	in *Instance
	l  net.Listener
}

// ErrStopped is the error of Listen after Stop.
var ErrStopped = errors.New("embed: the instance is stopped")

// Listen opens a listener on a TCP port of the overlay. The firewall of the class decides which callers reach it.
func (in *Instance) Listen(port uint16) (*Listener, error) {
	in.mu.Lock()
	n := in.nebula
	in.mu.Unlock()
	if n == nil {
		return nil, ErrStopped
	}
	l, err := n.Listen(port)
	if err != nil {
		return nil, err
	}
	return &Listener{in: in, l: l}, nil
}

// Accept waits for the next connection and returns it with the identity of its caller (plan 73 §6). Over the limit of
// open connections, a connection ends at once and Accept waits for the next one.
func (l *Listener) Accept() (net.Conn, *serviceid.Identity, error) {
	in := l.in
	most := in.cfg.MaxConns
	if most <= 0 {
		most = overlayproxy.DefaultMaxConns
	}
	for {
		c, err := l.l.Accept()
		if err != nil {
			return nil, nil, err
		}
		in.mu.Lock()
		full := in.nconns >= most
		if !full {
			in.nconns++
		}
		in.mu.Unlock()
		if full {
			in.log.Warn("connection refused: the instance has its maximum of open connections", "max", most)
			_ = c.Close()
			continue
		}
		remote := addrOf(c.RemoteAddr())
		id := in.caller(remote)
		cc := &conn{Conn: c, in: in, remote: remote, id: id}
		in.mu.Lock()
		in.conns[cc] = true
		in.mu.Unlock()
		return cc, id, nil
	}
}

// Close closes the listener (the open connections stay).
func (l *Listener) Close() error { return l.l.Close() }

// Port returns the port of the listener.
func (l *Listener) Port() uint16 {
	if a, ok := l.l.Addr().(*net.TCPAddr); ok {
		return uint16(a.Port)
	}
	return 0
}

// addrOf returns the IP address of a network address (invalid when it has none).
func addrOf(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// caller is the identity of a caller: the entry of the caller table of the bundle, confirmed by the certificate of the
// tunnel (callertable.Lookup); without the table (the class has no option identity), the kind unknown.
func (in *Instance) caller(remote netip.Addr) *serviceid.Identity {
	in.mu.Lock()
	id, n := in.bundle.GetWorkloadIdentity(), in.nebula
	in.mu.Unlock()
	if id == nil {
		return &serviceid.Identity{V: serviceid.Version, Kind: serviceid.KindUnknown, Network: in.network(),
			Service: in.className()}
	}
	t := callertable.TableOf(hex.EncodeToString(in.fp), id.GetService(), id.GetCallers())
	if in.peerCert != nil {
		return t.Lookup(remote, in.peerCert(remote))
	}
	return overlayproxy.CallerOf(t, n, remote)
}

// className is the name of the class: the second label of the certificate name (<instance>.<class>.<zone>), else
// the name of the configuration.
func (in *Instance) className() string {
	if _, rest, ok := strings.Cut(in.Status().Name, "."); ok {
		if class, _, ok := strings.Cut(rest, "."); ok {
			return class
		}
	}
	return in.cfg.Class
}

// recheck computes the identity of each open connection again (after a new configuration) and closes each connection
// whose identity changed (plan 73 §5: the close after a change).
func (in *Instance) recheck() {
	in.mu.Lock()
	all := make([]*conn, 0, len(in.conns))
	for c := range in.conns {
		all = append(all, c)
	}
	in.mu.Unlock()
	for _, c := range all {
		if !callertable.SameIdentity(in.caller(c.remote), c.id) {
			in.log.Info("a connection closed: the identity of the caller changed", "caller", c.remote)
			_ = c.Close()
		}
	}
}

// conn is an accepted connection: Close frees its place in the limit.
type conn struct {
	net.Conn
	in     *Instance
	remote netip.Addr
	id     *serviceid.Identity
	once   sync.Once
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.in.mu.Lock()
		delete(c.in.conns, c)
		c.in.nconns--
		c.in.mu.Unlock()
	})
	return err
}
