package embed

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// acceptQueue is the number of connections that wait for Accept (S-629). They count in the limit of the open
// connections; over the queue or the limit, a connection ends at once.
const acceptQueue = 64

// Listener accepts the connections of one TCP port of the overlay. Before Nebula runs, it waits (plan 73 DR-7). When
// it opens, a goroutine accepts the connections of the stack at once and keeps them in a queue for Accept (S-629):
// the stack keeps no connection that the limit does not count.
type Listener struct {
	in    *Instance
	port  uint16
	ready chan struct{} // closed when l or err is set
	queue chan *conn
	done  chan struct{} // closed when the accept loop ends (after loopErr is set)

	mu      sync.Mutex
	l       net.Listener
	err     error
	loopErr error
}

// ErrStopped is the error of Listen and Accept after Stop.
var ErrStopped = errors.New("embed: the instance is stopped")

// ErrIdentityChanged is the reason of the close of a connection whose caller identity changed (Conn.Err; plan 78
// §4.8).
var ErrIdentityChanged = errors.New("embed: the identity of the caller changed")

// Conn is an accepted connection (Accept gives a net.Conn that is a Conn).
type Conn interface {
	net.Conn
	// CloseWrite closes the write side (the caller reads the end of the data); the read side stays.
	CloseWrite() error
	// Done is closed at the close of the connection, also at a close of the instance (recheck).
	Done() <-chan struct{}
	// Err is the reason of the close (nil before it): ErrIdentityChanged after a change of the caller identity,
	// net.ErrClosed after a close of the application.
	Err() error
}

// perCallerWarnEach is the shortest time between two log lines of the limit for each caller of one caller.
const perCallerWarnEach = 10 * time.Second

// Listen opens a listener on a TCP port of the overlay. The firewall of the class decides which callers reach it.
// Before Nebula runs, the listener opens with Nebula; a port that is in use is then the error of Accept.
func (in *Instance) Listen(port uint16) (*Listener, error) {
	if port == 0 {
		return nil, errors.New("embed: listen: port 0")
	}
	l := &Listener{in: in, port: port, ready: make(chan struct{}), queue: make(chan *conn, acceptQueue),
		done: make(chan struct{})}
	in.mu.Lock()
	n, stopped := in.nebula, in.stopped
	if n == nil && !stopped {
		in.pending = append(in.pending, l)
	}
	in.mu.Unlock()
	switch {
	case stopped:
		return nil, ErrStopped
	case n != nil:
		l.open(n)
		if l.err != nil {
			return nil, l.err
		}
	}
	return l, nil
}

// open opens the listener in Nebula.
func (l *Listener) open(n *overlayproxy.Nebula) {
	l.started(n.Listen(l.port))
}

// started takes the listener of the stack (or its error) and starts the accept loop.
func (l *Listener) started(nl net.Listener, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil { // closed before
		if nl != nil {
			_ = nl.Close()
		}
		return
	}
	l.l, l.err = nl, err
	close(l.ready)
	if err == nil {
		go l.loop(nl)
	}
}

// loop accepts the connections of the stack until the listener ends (S-629): each one takes a place in the limit
// of the open connections and waits in the queue for Accept; over the limit or the queue it ends at once.
func (l *Listener) loop(nl net.Listener) {
	in := l.in
	most := in.cfg.MaxConns
	if most <= 0 {
		most = overlayproxy.DefaultMaxConns
	}
	for {
		c, err := nl.Accept()
		if err != nil {
			l.mu.Lock()
			l.loopErr = err
			l.mu.Unlock()
			close(l.done)
			return
		}
		remote := addrOf(c.RemoteAddr())
		in.mu.Lock()
		full := in.nconns >= most
		// Plan 78 §4.6: the limit for each caller, before the queue (one caller does not fill it for the others).
		callerFull := !full && in.cfg.MaxConnsPerCaller > 0 && in.perCaller[remote] >= in.cfg.MaxConnsPerCaller
		warnCaller := callerFull && in.warnCaller(remote)
		if !full && !callerFull {
			in.nconns++
			if in.perCaller == nil {
				in.perCaller = map[netip.Addr]int{}
			}
			in.perCaller[remote]++
		}
		in.mu.Unlock()
		if full {
			in.log.Warn("connection refused: the instance has its maximum of open connections", "max", most)
			_ = c.Close()
			continue
		}
		if callerFull {
			if warnCaller {
				in.log.Warn("connection refused: the caller has its maximum of open connections", "caller", remote,
					"max", in.cfg.MaxConnsPerCaller)
			}
			_ = c.Close()
			continue
		}
		cc := newConn(c, in, remote, in.caller(remote))
		in.mu.Lock()
		in.conns[cc] = true
		in.mu.Unlock()
		// S-637: a new caller table between the identity and the record: its recheck did not see the connection.
		if !callertable.SameIdentity(in.caller(remote), cc.id) {
			in.log.Info("a connection closed: the identity of the caller changed", "caller", remote)
			_ = cc.closeWith(ErrIdentityChanged)
			continue
		}
		select {
		case l.queue <- cc:
		default:
			in.log.Warn("connection refused: the application does not accept the connections", "waiting",
				acceptQueue)
			_ = cc.Close()
		}
	}
}

// fail ends a listener that did not open (Stop, Close).
func (l *Listener) fail(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.l != nil || l.err != nil {
		return
	}
	l.err = err
	close(l.ready)
}

// Accept waits for the next connection and returns it with the identity of its caller (plan 73 §6). The connections
// wait in a queue that counts in the limit of the open connections (S-629).
func (l *Listener) Accept() (net.Conn, *serviceid.Identity, error) {
	<-l.ready
	l.mu.Lock()
	err := l.err
	l.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	select {
	case cc := <-l.queue:
		return cc, cc.id, nil
	case <-l.done:
	}
	select { // a connection that came before the end
	case cc := <-l.queue:
		return cc, cc.id, nil
	default:
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return nil, nil, l.loopErr
}

// Close closes the listener (the open connections stay; the connections that wait for Accept end).
func (l *Listener) Close() error {
	l.fail(net.ErrClosed)
	l.mu.Lock()
	nl := l.l
	l.mu.Unlock()
	if nl == nil {
		return nil
	}
	err := nl.Close()
	<-l.done
	for {
		select {
		case cc := <-l.queue:
			_ = cc.Close()
		default:
			return err
		}
	}
}

// Port returns the port of the listener.
func (l *Listener) Port() uint16 { return l.port }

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
	var t *callertable.IdentityTable
	if id != nil {
		t = callertable.TableOf(hex.EncodeToString(in.fp), id.GetService(), id.GetCallers()).
			WithCert(id.GetMode(), id.GetCertPath())
	}
	var peer *callertable.PeerCert
	if in.peerCert != nil {
		peer = in.peerCert(remote)
	} else {
		peer = n.Peer(remote)
	}
	return overlayproxy.CallerOf(t, peer, remote, in.network(), in.className())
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
			_ = c.closeWith(ErrIdentityChanged)
		}
	}
}

// warnCaller reports whether the refusal of a caller at its limit gets a log line (at most one each
// perCallerWarnEach for each caller). The caller holds in.mu.
func (in *Instance) warnCaller(remote netip.Addr) bool {
	now := time.Now()
	if in.callerWarned == nil {
		in.callerWarned = map[netip.Addr]time.Time{}
	}
	if last, ok := in.callerWarned[remote]; ok && now.Sub(last) < perCallerWarnEach {
		return false
	}
	if len(in.callerWarned) >= 1024 { // keep the map small: remove the old entries
		for a, t := range in.callerWarned {
			if now.Sub(t) >= perCallerWarnEach {
				delete(in.callerWarned, a)
			}
		}
	}
	in.callerWarned[remote] = now
	return true
}

// conn is an accepted connection: Close frees its place in the limits.
type conn struct {
	net.Conn
	in     *Instance
	remote netip.Addr
	id     *serviceid.Identity
	once   sync.Once
	done   chan struct{} // closed at the close
	reason error         // set before done is closed
}

// newConn returns an accepted connection.
func newConn(c net.Conn, in *Instance, remote netip.Addr, id *serviceid.Identity) *conn {
	return &conn{Conn: c, in: in, remote: remote, id: id, done: make(chan struct{})}
}

func (c *conn) Close() error { return c.closeWith(net.ErrClosed) }

// closeWith closes the connection; the first close sets the reason (Err), closes Done and frees the places.
func (c *conn) closeWith(reason error) error {
	first := false
	c.once.Do(func() { // the reason before the close of the socket: a reader of the socket then sees it
		first = true
		c.reason = reason
		close(c.done)
	})
	err := c.Conn.Close()
	if first {
		c.in.mu.Lock()
		delete(c.in.conns, c)
		c.in.nconns--
		if n := c.in.perCaller[c.remote]; n > 1 {
			c.in.perCaller[c.remote] = n - 1
		} else {
			delete(c.in.perCaller, c.remote)
		}
		c.in.mu.Unlock()
	}
	return err
}

// Done is closed at the close of the connection (plan 78 §4.8).
func (c *conn) Done() <-chan struct{} { return c.done }

// Err is the reason of the close (nil before it).
func (c *conn) Err() error {
	select {
	case <-c.done:
		return c.reason
	default:
		return nil
	}
}

// CloseWrite closes the write side of the connection (the peer reads the end of the data); the read side stays.
func (c *conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// IdentityJSON is the JSON of an identity for the application (magrathea_listener_accept) and for a handler of
// workload run (MAGRATHEA_IDENTITY): the form of libmagrathea-serviceid (the TLV 0xE0 with the version 1, without the
// addresses; plan 74 step e, question 636). nil gives the kind unknown.
func IdentityJSON(id *serviceid.Identity) []byte {
	cp := serviceid.Identity{Kind: serviceid.KindUnknown}
	if id != nil {
		cp = *id
	}
	cp.V = serviceid.Version
	b, err := json.Marshal(&cp)
	if err != nil {
		return []byte("{}")
	}
	return b
}
