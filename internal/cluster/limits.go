package cluster

// The limits of the listener (S-04 of the review of 2026-11-29): an attacker on the internet must not use all memory
// and file descriptors of a server node with open connections or slow TLS handshakes. The defaults leave room for many
// devices behind one NAT (the Android app reaches the nodes on their public endpoints).

import (
	"net"
	"sync"
)

var (
	maxConnsPerSource      = 256  // open connections of one source address
	maxHandshakesPerSource = 16   // TLS handshakes in progress of one source address
	maxHandshakes          = 1024 // TLS handshakes in progress of all sources
)

// sourceLimits counts the connections and the handshakes of each source address.
type sourceLimits struct {
	mu        sync.Mutex
	conns     map[string]int
	shakes    map[string]int
	shakesAll int
}

func newSourceLimits() *sourceLimits {
	return &sourceLimits{conns: map[string]int{}, shakes: map[string]int{}}
}

func sourceOf(a net.Addr) string {
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// handshake takes a handshake slot of the source; false: no free slot. done frees it.
func (s *sourceLimits) handshake(src string) (done func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shakes[src] >= maxHandshakesPerSource || s.shakesAll >= maxHandshakes {
		return nil, false
	}
	s.shakes[src]++
	s.shakesAll++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.shakes[src]--; s.shakes[src] <= 0 {
				delete(s.shakes, src)
			}
			s.shakesAll--
		})
	}, true
}

// limitedListener closes a new connection of a source that has maxConnsPerSource open connections.
type limitedListener struct {
	net.Listener
	s *sourceLimits
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := sourceOf(c.RemoteAddr())
		l.s.mu.Lock()
		full := l.s.conns[src] >= maxConnsPerSource
		if !full {
			l.s.conns[src]++
		}
		l.s.mu.Unlock()
		if full {
			c.Close()
			continue
		}
		return &countedConn{Conn: c, s: l.s, src: src}, nil
	}
}

// countedConn frees its count at the first Close.
type countedConn struct {
	net.Conn
	s    *sourceLimits
	src  string
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.s.mu.Lock()
		if c.s.conns[c.src]--; c.s.conns[c.src] <= 0 {
			delete(c.s.conns, c.src)
		}
		c.s.mu.Unlock()
	})
	return c.Conn.Close()
}
