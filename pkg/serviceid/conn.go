package serviceid

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// ErrNotServiceConn is the error of From for a connection that Listen did not accept.
var ErrNotServiceConn = errors.New("serviceid: not a connection of serviceid.Listen")

// headerTimeout is HeaderTimeout (a variable for the tests).
var headerTimeout = HeaderTimeout

// Conn is a connection of Listen. The first Read, RemoteAddr or From reads the header. After an error of the header,
// the connection is closed and each Read returns the error.
type Conn struct {
	net.Conn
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
		c.id, c.err = ReadHeader(c.Conn)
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

// listener is the listener of Listen.
type listener struct {
	*net.UnixListener
	uid int
}

// Accept returns the next connection whose peer has the uid of the proxy. It closes each other connection.
func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if uid, err := peerUID(c); err != nil || uid != l.uid {
			_ = c.Close()
			continue
		}
		return &Conn{Conn: c}, nil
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
// Accept returns only connections whose peer has the uid proxyUID (the user magrathea-services, a number), as a *Conn.
// The socket gets the mode 0666, independent of the umask: the supervisor of the proxies has another uid, and a
// connect needs the write permission. The check of the uid in Accept is the control (S-476).
func Listen(path string, proxyUID int) (net.Listener, error) {
	if err := supported(); err != nil {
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
	fl, err := FileListener(l, proxyUID)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	l.SetUnlinkOnClose(true) // Listen made the socket file: Close removes it
	return fl, nil
}

// FileListener gives the Accept of Listen to a unix socket listener that the caller made, for example a socket of a
// systemd socket unit (net.FileListener of the file descriptor 3). Accept returns only connections whose peer has the
// uid proxyUID, as a *Conn. FileListener does not change the mode of the socket, and Close does not remove the socket
// file: the maker of the listener owns them. Use it when the listener must have another uid than the backend, for
// example root on a host that root joined.
func FileListener(l *net.UnixListener, proxyUID int) (net.Listener, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	return &listener{UnixListener: l, uid: proxyUID}, nil
}
