package agent

// The limit of connections of the agent socket (S-80, SR-2026-12-03): with polkit the socket has the mode 0666, so
// each user of the host can connect. One user (UID) gets at most connLimitPerUID connections at the same time; root
// has no limit. A connection over the limit is closed at once.

import (
	"net"
	"sync"
)

// connLimitPerUID is the most open connections of one UID (the frontends of one user need a few).
const connLimitPerUID = 16

// connLimitTotal is the most open connections of all UIDs but root (S-138, SR-2026-12-05: a user with subordinate UIDs
// in a user namespace has more UIDs).
const connLimitTotal = 256

type uidLimitListener struct {
	net.Listener
	limit int
	total int // the limit of all UIDs but root
	mu    sync.Mutex
	open  map[uint32]int
	all   int
}

func newUIDLimitListener(l net.Listener, limit int) *uidLimitListener {
	return &uidLimitListener{Listener: l, limit: limit, total: connLimitTotal, open: map[uint32]int{}}
}

func (l *uidLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		_, uid, err := peerCred(c)
		if err != nil || uid == 0 {
			return c, nil
		}
		l.mu.Lock()
		if l.open[uid] >= l.limit || l.all >= l.total {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open[uid]++
		l.all++
		l.mu.Unlock()
		return &countedConn{Conn: c, done: func() {
			l.mu.Lock()
			l.open[uid]--
			l.all--
			l.mu.Unlock()
		}}, nil
	}
}

// countedConn frees the place of its UID at the close.
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

// unwrapConn returns the connection of the socket below a countedConn (for SO_PEERCRED).
func unwrapConn(c net.Conn) net.Conn {
	if cc, ok := c.(*countedConn); ok {
		return cc.Conn
	}
	return c
}
