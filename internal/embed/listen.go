package embed

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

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
		in.mu.Lock()
		full := in.nconns >= most
		if !full {
			in.nconns++
		}
		in.mu.Unlock()
		if full {
			in.log.Warn("connection refused: the instance has its maximum of open connections", "max", most)
			_ = c.Close()
			continue
		}
		remote := addrOf(c.RemoteAddr())
		cc := &conn{Conn: c, in: in, remote: remote, id: in.caller(remote)}
		in.mu.Lock()
		in.conns[cc] = true
		in.mu.Unlock()
		// S-637: a new caller table between the identity and the record: its recheck did not see the connection.
		if !callertable.SameIdentity(in.caller(remote), cc.id) {
			in.log.Info("a connection closed: the identity of the caller changed", "caller", remote)
			_ = cc.Close()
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
		t = callertable.TableOf(hex.EncodeToString(in.fp), id.GetService(), id.GetCallers())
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
			_ = c.Close()
		}
	}
}

// conn is an accepted connection: Close frees its place in the limit.
type conn struct {
	net.Conn
	in     *Instance
	remote netip.Addr
	id     *serviceid.Identity
	once   sync.Once
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.in.mu.Lock()
		delete(c.in.conns, c)
		c.in.nconns--
		c.in.mu.Unlock()
	})
	return err
}

// CloseWrite closes the write side of the connection (the peer reads the end of the data); the read side stays.
func (c *conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
