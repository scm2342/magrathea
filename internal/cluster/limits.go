package cluster

// The limits of the listener (S-04 of the review of 2026-11-29): an attacker on the internet must not use all memory
// and file descriptors of a server node with open connections or slow TLS handshakes. The defaults leave room for many
// devices behind one NAT (the Android app reaches the nodes on their public endpoints).

import (
	"net"
	"sync"
	"time"
)

var (
	maxConnsPerSource      = 256  // open connections of one source address
	maxHandshakesPerSource = 16   // TLS handshakes in progress of one source address
	maxHandshakes          = 1024 // TLS handshakes in progress of all sources
	// handshakeWait: a connection waits this long for a free handshake slot (a burst of one client, or of many
	// devices behind one NAT after a restart), then it closes. The waiting connections count as open connections.
	handshakeWait = 10 * time.Second
)

// sourceLimits counts the connections and the handshakes of each source address.
type sourceLimits struct {
	mu     sync.Mutex
	conns  map[string]int
	shakes map[string]*slots
	all    chan struct{} // the handshake slots of all sources
}

// slots are the handshake slots of one source; users counts the holders and the waiters (the entry goes at 0).
type slots struct {
	ch    chan struct{}
	users int
}

func newSourceLimits() *sourceLimits {
	return &sourceLimits{conns: map[string]int{}, shakes: map[string]*slots{}, all: make(chan struct{}, maxHandshakes)}
}

func sourceOf(a net.Addr) string {
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// handshake waits up to handshakeWait for a handshake slot of the source and of all sources; false: none became
// free. done frees the slot.
func (s *sourceLimits) handshake(src string) (done func(), ok bool) {
	s.mu.Lock()
	sl := s.shakes[src]
	if sl == nil {
		sl = &slots{ch: make(chan struct{}, maxHandshakesPerSource)}
		s.shakes[src] = sl
	}
	sl.users++
	s.mu.Unlock()
	leave := func() {
		s.mu.Lock()
		if sl.users--; sl.users == 0 {
			delete(s.shakes, src)
		}
		s.mu.Unlock()
	}
	timer := time.NewTimer(handshakeWait)
	defer timer.Stop()
	select {
	case sl.ch <- struct{}{}:
	case <-timer.C:
		leave()
		return nil, false
	}
	select {
	case s.all <- struct{}{}:
	case <-timer.C:
		<-sl.ch
		leave()
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-s.all
			<-sl.ch
			leave()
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
