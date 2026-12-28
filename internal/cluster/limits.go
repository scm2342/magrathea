package cluster

// The limits of the listener (S-04 of the review of 2026-11-29, S-589): the open connections and the TLS handshakes in
// progress of each source (an IPv4 address or an IPv6 /64) and of all sources. They limit the file descriptors and the
// memory of the connections, not the memory of the requests in them: internal/server/body.go limits those. The defaults
// leave room for many devices behind one NAT (the Android app reaches the nodes on their public endpoints).
//
// Many sources on the internet together (16 or more) can still use all connections of the internet. Two parts keep
// working then (S-608): the sources in the overlay have their own limit, and a node of the manifest gets a place of the
// reserve. Only the handshake shows whether a client is a node, so the reserve is a queue of handshakes: when it is
// full, the source with the most places loses its oldest one.

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scm2342/magrathea/internal/ratelimit"
)

var (
	maxConnsPerSource      = 256  // open connections of one source
	maxConns               = 4096 // open connections of all sources, for the internet and for the overlay each, without the nodes of the manifest
	reservedConns          = 256  // handshakes in progress above maxConns, for a node of the manifest
	maxHandshakesPerSource = 16   // TLS handshakes in progress of one source
	maxHandshakes          = 1024 // TLS handshakes in progress of all sources
	// handshakeWait: a connection waits this long for a free handshake slot (a burst of one client, or of many
	// devices behind one NAT after a restart), then it closes. The waiting connections count as open connections.
	handshakeWait = 10 * time.Second
	// handshakeTime and reserveTime are the longest TLS handshake of a client, and of a connection in the reserve.
	handshakeTime = 10 * time.Second
	reserveTime   = 5 * time.Second
)

// sourceLimits counts the connections and the handshakes of each source.
type sourceLimits struct {
	overlay atomic.Pointer[func(netip.Addr) bool] // nil: not known yet, each source is the internet

	mu      sync.Mutex
	conns   map[string]int
	total   [2]int         // the open connections of the internet and of the overlay, without the reserve
	reserve []*countedConn // the connections above maxConns, the oldest first
	shakes  map[string]*slots
	all     chan struct{} // the handshake slots of all sources
}

// pool is the index of total for an address.
func (s *sourceLimits) pool(a net.Addr) int {
	f := s.overlay.Load()
	if f == nil {
		return 0
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil && (*f)(ap.Addr().Unmap()) {
		return 1
	}
	return 0
}

// victim is the connection that leaves a full reserve: the oldest one of the source with the most places. Thus a client
// with many connections can not push out the only one of a node. With s.mu.
func (s *sourceLimits) victim() *countedConn {
	n := map[string]int{}
	most := 0
	for _, c := range s.reserve {
		n[c.src]++
		most = max(most, n[c.src])
	}
	for _, c := range s.reserve {
		if n[c.src] == most {
			return c
		}
	}
	return nil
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

// limitedListener closes a new connection of a source that has maxConnsPerSource open connections. Above maxConns, the
// connection goes into the reserve: only the handshake shows whether the client is a node of the manifest (Mux.route).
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
		cc := &countedConn{Conn: c, s: l.s, src: sourceOf(c.RemoteAddr()), pool: l.s.pool(c.RemoteAddr())}
		var out *countedConn
		l.s.mu.Lock()
		full := l.s.conns[cc.src] >= maxConnsPerSource
		if !full {
			l.s.conns[cc.src]++
			if cc.over = l.s.total[cc.pool] >= maxConns; !cc.over {
				l.s.total[cc.pool]++
			} else if l.s.reserve = append(l.s.reserve, cc); len(l.s.reserve) > reservedConns {
				out = l.s.victim()
			}
		}
		l.s.mu.Unlock()
		if full {
			c.Close()
			continue
		}
		if out != nil {
			out.Close() // its handshake ends with an error
			if out == cc {
				continue
			}
		}
		return cc, nil
	}
}

// countedConn frees its count at the first Close or uncount.
type countedConn struct {
	net.Conn
	s    *sourceLimits
	src  string
	pool int
	over bool // in the reserve: only for a node of the manifest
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
		defer c.s.mu.Unlock()
		if !c.over {
			c.s.total[c.pool]--
		} else if i := slices.Index(c.s.reserve, c); i >= 0 {
			c.s.reserve = slices.Delete(c.s.reserve, i, i+1)
		}
		if c.s.conns[c.src]--; c.s.conns[c.src] <= 0 {
			delete(c.s.conns, c.src)
		}
	})
}
