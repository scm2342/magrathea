package serviceid

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// ErrNotServiceConn is the error of From for a connection that Listen did not accept.
var ErrNotServiceConn = errors.New("serviceid: not a connection of serviceid.Listen")

// headerTimeout is HeaderTimeout (a variable for the tests).
var headerTimeout = HeaderTimeout

// Policy is what the reader of a unix socket requires (plan 74 step d, question 635): the uid of the sender, and the
// network and the service of the header. A header for another network or service closes the connection.
type Policy struct {
	ProxyUID int    // the uid of the sender: the user magrathea-services, or the uid of the sidecar
	Network  string // the fingerprint of the network (hex), the field network
	Service  string // the field service: <service>.<device> or <service>.<namespace>.<cluster>
}

// read reads the header of a unix socket for the network and the service of p.
func (p Policy) read(r io.Reader) (*Identity, error) {
	id, err := ReadHeader(r)
	switch {
	case err != nil:
		return nil, err
	case id.Network != p.Network:
		return nil, fmt.Errorf("%w: the header is for another network", ErrHeader)
	case id.Service != p.Service:
		return nil, fmt.Errorf("%w: the header is for another service", ErrHeader)
	}
	return id, nil
}

func (p Policy) check() error {
	switch {
	case p.ProxyUID < 0:
		return errors.New("serviceid: the policy has no uid of the sender")
	case p.Network == "":
		return errors.New("serviceid: the policy has no network")
	case p.Service == "":
		return errors.New("serviceid: the policy has no service")
	}
	return nil
}

// Conn is a connection of Listen. The first Read, RemoteAddr or From reads the header. After an error of the header,
// the connection is closed and each Read returns the error.
type Conn struct {
	net.Conn
	p    Policy
	read func(net.Conn) (*Identity, error) // WrapConn: the reader of another header (nil: ReadHeader and p)
	once sync.Once
	id   *Identity
	err  error
	mu   sync.Mutex
	rd   time.Time // the read deadline of the application (S-477)
}

// readDeadline returns the read deadline that the application set.
func (c *Conn) readDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rd
}

func (c *Conn) header() (*Identity, error) {
	c.once.Do(func() {
		// The earlier one of the time limit of the header and the deadline of the application.
		d := time.Now().Add(headerTimeout)
		if app := c.readDeadline(); !app.IsZero() && app.Before(d) {
			d = app
		}
		_ = c.Conn.SetReadDeadline(d)
		if c.read != nil {
			c.id, c.err = c.read(c.Conn)
		} else {
			c.id, c.err = c.p.read(c.Conn)
		}
		if c.err != nil {
			_ = c.Conn.Close()
			return
		}
		// The deadline of the application again (S-477, SR-2026-12-22): none clears it.
		_ = c.Conn.SetReadDeadline(c.readDeadline())
	})
	return c.id, c.err
}

// SetDeadline sets the read and write deadlines; the read of the header keeps the read deadline.
func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline; the read of the header keeps it.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rd = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

// Read reads the data after the header.
func (c *Conn) Read(b []byte) (int, error) {
	if _, err := c.header(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

// RemoteAddr returns the overlay address of the caller (a *net.TCPAddr) when the header has addresses, else the
// address of the unix socket.
func (c *Conn) RemoteAddr() net.Addr {
	if id, err := c.header(); err == nil && id.Source.IsValid() {
		return net.TCPAddrFromAddrPort(id.Source)
	}
	return c.Conn.RemoteAddr()
}

// NetConn returns the unix socket connection.
func (c *Conn) NetConn() net.Conn { return c.Conn }

// From returns the identity of the caller of a connection of Listen (also through a connection with the method
// NetConn, for example a *tls.Conn). It reads the header when the connection did not read it yet.
func From(c net.Conn) (*Identity, error) {
	for range 8 {
		switch x := c.(type) {
		case *Conn:
			return x.header()
		case interface{ NetConn() net.Conn }:
			c = x.NetConn()
		default:
			return nil, ErrNotServiceConn
		}
	}
	return nil, ErrNotServiceConn
}

// WrapConn returns a connection whose first Read, RemoteAddr or From reads the header with read, with the time limit
// of the header, as a connection of Listen. read must check the header completely (the network and the service too).
// The listener of pkg/serviceid/signed uses it, so that From gives the identity on each transport (plan 74 step d).
func WrapConn(c net.Conn, read func(net.Conn) (*Identity, error)) *Conn {
	return &Conn{Conn: c, read: read}
}

// listener is the listener of Listen.
type listener struct {
	*net.UnixListener
	p Policy
}

// Accept returns the next connection whose peer has the uid of the proxy. It closes each other connection.
func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if uid, err := peerUID(c); err != nil || uid != l.p.ProxyUID {
			_ = c.Close()
			continue
		}
		return &Conn{Conn: c, p: l.p}, nil
	}
}

// PeerUID returns the uid of the peer of a unix socket connection (SO_PEERCRED: the credentials at the connect or at
// the listen). A sender that connects to a backend, for example the verifying sidecar in a Kubernetes pod, compares it
// with the uid of the backend before it writes a header. It is an error on systems other than Linux.
func PeerUID(c *net.UnixConn) (int, error) {
	if err := supported(); err != nil {
		return 0, err
	}
	return peerUID(c)
}

// Listen makes a listener on the unix socket path (the caller makes its directory; an old socket file is an error).
// Accept returns only connections whose peer has the uid p.ProxyUID (the user magrathea-services, a number), as a
// *Conn; the header must have the network and the service of p.
// The socket gets the mode 0666, independent of the umask: the supervisor of the proxies has another uid, and a
// connect needs the write permission. The check of the uid in Accept is the control (S-476).
func Listen(path string, p Policy) (net.Listener, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		_ = l.Close()
		return nil, err
	}
	fl, err := FileListener(l, p)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	l.SetUnlinkOnClose(true) // Listen made the socket file: Close removes it
	return fl, nil
}

// FileListener gives the Accept of Listen to a unix socket listener that the caller made, for example a socket of a
// systemd socket unit (net.FileListener of the file descriptor 3). Accept returns only connections whose peer has the
// uid p.ProxyUID, as a *Conn, and the header must have the network and the service of p. FileListener does not change the mode of the socket, and Close does not remove the socket
// file: the maker of the listener owns them. Use it when the listener must have another uid than the backend, for
// example root on a host that root joined.
func FileListener(l *net.UnixListener, p Policy) (net.Listener, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	return &listener{UnixListener: l, p: p}, nil
}
