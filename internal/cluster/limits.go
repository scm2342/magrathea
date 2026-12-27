package cluster

// The limits of the listener (S-04 of the review of 2026-11-29, S-589): the open connections and the TLS handshakes in
// progress of each source (an IPv4 address or an IPv6 /64) and of all sources. They limit the file descriptors and the
// memory of the connections, not the memory of the requests in them: internal/server/body.go limits those. The defaults
// leave room for many devices behind one NAT (the Android app reaches the nodes on their public endpoints). Many
// sources together can still use all connections of the clients; the nodes of the manifest then keep their own.

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/ratelimit"
)

var (
	maxConnsPerSource      = 256  // open connections of one source
	maxConns               = 4096 // open connections of all sources, without the ones of the nodes of the manifest
	reservedConns          = 256  // connections above maxConns, only for the handshake of a node of the manifest
	maxHandshakesPerSource = 16   // TLS handshakes in progress of one source
	maxHandshakes          = 1024 // TLS handshakes in progress of all sources
	// handshakeWait: a connection waits this long for a free handshake slot (a burst of one client, or of many
	// devices behind one NAT after a restart), then it closes. The waiting connections count as open connections.
	handshakeWait = 10 * time.Second
)

// sourceLimits counts the connections and the handshakes of each source.
type sourceLimits struct {
	mu     sync.Mutex
	conns  map[string]int
	total  int // the sum of conns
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

// sourceOf is the key of a source: an IPv4 address or the /64 of an IPv6 address (as the rate limits).
func sourceOf(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ratelimit.SourceKey(ap.Addr())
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

// limitedListener closes a new connection of a source that has maxConnsPerSource open connections. Above maxConns, it
// takes reservedConns more: only the handshake shows whether the client is a node of the manifest (Mux.route).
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
		full := l.s.conns[src] >= maxConnsPerSource || l.s.total >= maxConns+reservedConns
		over := l.s.total >= maxConns
		if !full {
			l.s.conns[src]++
			l.s.total++
		}
		l.s.mu.Unlock()
		if full {
			c.Close()
			continue
		}
		return &countedConn{Conn: c, s: l.s, src: src, over: over}, nil
	}
}

// countedConn frees its count at the first Close or uncount.
type countedConn struct {
	net.Conn
	s    *sourceLimits
	src  string
	over bool // taken above maxConns: only for a node of the manifest
	once sync.Once
}

func (c *countedConn) Close() error {
	c.uncount()
	return c.Conn.Close()
}

// uncount frees the count: the connection of a node of the manifest does not use the limits of the clients.
func (c *countedConn) uncount() {
	c.once.Do(func() {
		c.s.mu.Lock()
		c.s.total--
		if c.s.conns[c.src]--; c.s.conns[c.src] <= 0 {
			delete(c.s.conns, c.src)
		}
		c.s.mu.Unlock()
	})
}
