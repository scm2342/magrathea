package zone

import (
	"net"
	"net/netip"
	"sync"
)

// perSourceTCP is the most TCP connections of one source address to the DNS of a WireGuard bridge at the same time
// (S-429): a peer can not take all connections of the other peers.
const perSourceTCP = 8

// LimitPerSource returns l with at most max open connections for each source address: Accept closes each connection
// above it at once and waits for the next one.
func LimitPerSource(l net.Listener, max int) net.Listener {
	return &limitListener{Listener: l, max: max, open: map[netip.Addr]int{}}
}

type limitListener struct {
	net.Listener
	max  int
	mu   sync.Mutex
	open map[netip.Addr]int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		var src netip.Addr
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			src = a.AddrPort().Addr().Unmap()
		}
		l.mu.Lock()
		if l.open[src] >= l.max {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[src]++
		l.mu.Unlock()
		return &limitConn{Conn: c, release: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.open[src]--; l.open[src] <= 0 {
				delete(l.open, src)
			}
		}}, nil
	}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
