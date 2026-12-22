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
}

func (c *Conn) header() (*Identity, error) {
	c.once.Do(func() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(headerTimeout))
		c.id, c.err = ReadHeader(c.Conn)
		if c.err != nil {
			_ = c.Conn.Close()
			return
		}
		_ = c.Conn.SetReadDeadline(time.Time{})
	})
	return c.id, c.err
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
	return &listener{UnixListener: l, uid: proxyUID}, nil
}
