// Package cluster is the network between the server nodes (plans/23, spike raftcluster): one TLS port for each
// node, split by ALPN. Raft (ALPN magrathea-raft/1) and the forwarding of writes to the leader (ALPN
// magrathea-forward/1) need mutual TLS with a node key of the current cluster manifest; all other connections are
// the API (HTTP), as before.
package cluster

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// ALPN protocols of the cluster.
const (
	ALPNRaft    = "magrathea-raft/1"
	ALPNForward = "magrathea-forward/1"
	ALPNAttest  = "magrathea-attest/1"  // the attestation of a checkpoint (ADR-0042)
	ALPNFresh   = "magrathea-fresh/1"   // the signature of a freshness statement of the manifest (ADR-0043)
	ALPNCredKey = "magrathea-credkey/1" // the signature of a statement of the credential key (ADR-0078)
	ALPNAttach  = "magrathea-attach/1"  // the signature of a statement of the attachments (plan 60 §3.4)
	// ALPNAdminSession: the signature of a statement of a session of an admin (plan 65 §5, question 561).
	ALPNAdminSession = "magrathea-adminsess/1"
	// ALPNReport: an anonymous report that a node sends to the leader (plan 65 §3.6), not in the Raft log.
	ALPNReport = "magrathea-report/1"
)

// Peers are the server nodes of the current cluster manifest.
type Peers interface {
	// NodeOfPin returns the node with this TLS key pin (SHA-256 of the SPKI).
	NodeOfPin(pin []byte) (string, bool)
	// Pin returns the TLS key pin of the node.
	Pin(nodeID string) ([]byte, bool)
	// Addresses returns the host:port addresses of the API of the node: the overlay address first (Nebula between
	// the nodes, plans/02), then the public endpoints.
	Addresses(nodeID string) []string
	// IsVoter reports whether the node is a voter of the manifest: only voters open Raft connections (ADR-0042).
	IsVoter(nodeID string) bool
}

func pinOf(raw [][]byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("cluster: no peer certificate")
	}
	c, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return sum[:], nil
}

// Mux splits the connections of the TLS listener by ALPN.
type Mux struct {
	ln      net.Listener
	peers   Peers
	log     *slog.Logger
	raft    chan net.Conn
	forward chan net.Conn
	attest  chan net.Conn
	fresh   chan net.Conn
	credKey chan net.Conn
	attach  chan net.Conn
	admin   chan net.Conn
	report  chan net.Conn
	http    *chanListener
	limits  *sourceLimits // S-04, S-589: connections and handshakes of each source and of all sources
}

// Listen wraps l with TLS. cfg is the TLS configuration of the API; Listen adds the ALPN protocols and asks for a
// client certificate (the API does not need one; Raft and forwarding do).
func Listen(l net.Listener, cfg *tls.Config, peers Peers, log *slog.Logger) *Mux {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{ALPNRaft, ALPNForward, ALPNAttest, ALPNFresh, ALPNCredKey, ALPNAttach, ALPNAdminSession, ALPNReport,
		"h2", "http/1.1"}
	cfg.ClientAuth = tls.RequestClientCert
	lim := newSourceLimits()
	m := &Mux{ln: tls.NewListener(&limitedListener{Listener: l, s: lim}, cfg), limits: lim, peers: peers, log: log,
		raft:    make(chan net.Conn, 16),
		forward: make(chan net.Conn, 16), attest: make(chan net.Conn, 16), fresh: make(chan net.Conn, 16),
		credKey: make(chan net.Conn, 16),
		attach:  make(chan net.Conn, 16),
		admin:   make(chan net.Conn, 16),
		report:  make(chan net.Conn, 16),
		http:    &chanListener{ch: make(chan net.Conn, 64), addr: l.Addr(), closed: make(chan struct{})}}
	go m.serve()
	return m
}

// HTTP returns the listener of the API connections (TLS done).
func (m *Mux) HTTP() net.Listener { return m.http }

// ServeHTTP serves the API connections with srv. The mux did the TLS handshake; net/http serves HTTP/2 on such
// connections only when srv.TLSConfig lists "h2" (else HTTP/2 clients get a closed connection).
func (m *Mux) ServeHTTP(srv *http.Server) error {
	if srv.TLSConfig == nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	srv.TLSConfig = srv.TLSConfig.Clone()
	srv.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
	return srv.Serve(m.http)
}

// SetOverlay sets the test of an address of the overlay: these sources have their own limit of connections (S-608).
func (m *Mux) SetOverlay(f func(netip.Addr) bool) { m.limits.overlay.Store(&f) }

// Close stops the listener.
func (m *Mux) Close() error {
	m.http.Close()
	return m.ln.Close()
}

func (m *Mux) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			m.http.Close()
			return
		}
		go m.route(c.(*tls.Conn))
	}
}

func (m *Mux) route(c *tls.Conn) {
	counted, _ := c.NetConn().(*countedConn)
	done, wait := func() {}, reserveTime
	if counted == nil || !counted.over { // the reserve has its own limit: no slot of the clients (S-608)
		var ok bool
		if done, ok = m.limits.handshake(sourceOf(c.RemoteAddr())); !ok {
			c.Close() // S-04: too many handshakes in progress of this source, or of all sources
			return
		}
		wait = handshakeTime
	}
	_ = c.SetDeadline(time.Now().Add(wait))
	err := c.Handshake()
	done()
	if err != nil {
		c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	proto := c.ConnectionState().NegotiatedProtocol
	if proto != ALPNRaft && proto != ALPNForward && proto != ALPNAttest && proto != ALPNFresh && proto != ALPNCredKey &&
		proto != ALPNAttach && proto != ALPNAdminSession && proto != ALPNReport {
		if counted != nil && counted.over { // S-589: above the limit of all sources
			c.Close()
			return
		}
		select {
		case m.http.ch <- c:
		case <-m.http.closed:
			c.Close()
		}
		return
	}
	// Raft and forwarding: only a node of the manifest.
	var raw [][]byte
	for _, pc := range c.ConnectionState().PeerCertificates {
		raw = append(raw, pc.Raw)
	}
	pin, err := pinOf(raw)
	if err == nil {
		id, ok := m.peers.NodeOfPin(pin)
		switch {
		case !ok:
			err = errors.New("the key is not a node of the manifest")
		case proto == ALPNRaft && !m.peers.IsVoter(id):
			// A non-voter is never a leader or a candidate: it never sends entries, snapshots or votes (ADR-0042, F16).
			err = fmt.Errorf("%s is not a voter: no Raft connection", id)
		}
	}
	if err != nil {
		m.log.Warn("cluster connection refused", "remote", c.RemoteAddr().String(), "protocol", proto, "error", err)
		c.Close()
		return
	}
	if counted != nil {
		counted.uncount()
	}
	ch := m.raft
	switch proto {
	case ALPNForward:
		ch = m.forward
	case ALPNAttest:
		ch = m.attest
	case ALPNFresh:
		ch = m.fresh
	case ALPNCredKey:
		ch = m.credKey
	case ALPNAttach:
		ch = m.attach
	case ALPNAdminSession:
		ch = m.admin
	case ALPNReport:
		ch = m.report
	}
	select {
	case ch <- c:
	case <-m.http.closed:
		c.Close()
	}
}

// Dialer opens connections to other nodes with the node certificate, and checks their pins.
type Dialer struct {
	Cert  tls.Certificate
	Peers Peers
}

// Dial connects to the node with the ALPN protocol; it tries its addresses in order.
func (d *Dialer) Dial(ctx context.Context, nodeID, proto string) (*tls.Conn, error) {
	pin, ok := d.Peers.Pin(nodeID)
	if !ok {
		return nil, fmt.Errorf("cluster: %s is not a node of the manifest", nodeID)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{d.Cert},
		NextProtos:         []string{proto, tlspin.ChainALPN}, // the server selects proto; ChainALPN: ADR-0048
		InsecureSkipVerify: true,                              // the pin is the check
		VerifyConnection: func(cs tls.ConnectionState) error { // also for a resumed session (S-21)
			if err := tlspin.VerifyChain(tlspin.RawChain(cs), [][]byte{pin}, time.Now()); err != nil {
				return fmt.Errorf("cluster: the key of %s does not match its pin: %w", nodeID, err)
			}
			return nil
		}}
	var errs []error
	for _, addr := range d.Peers.Addresses(nodeID) {
		td := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: cfg}
		c, err := td.DialContext(ctx, "tcp", addr)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		tc := c.(*tls.Conn)
		if tc.ConnectionState().NegotiatedProtocol != proto {
			tc.Close()
			errs = append(errs, fmt.Errorf("%s: no %s (an older node?)", addr, proto))
			continue
		}
		return tc, nil
	}
	return nil, fmt.Errorf("cluster: no connection to %s: %w", nodeID, errors.Join(errs...))
}

// StreamLayer is the Raft transport of the mux: node IDs are the Raft addresses (plans/07).
type StreamLayer struct {
	m *Mux
	d *Dialer
}

// StreamLayer returns the Raft stream layer.
func (m *Mux) StreamLayer(d *Dialer) *StreamLayer { return &StreamLayer{m: m, d: d} }

func (s *StreamLayer) Accept() (net.Conn, error) {
	select {
	case c := <-s.m.raft:
		return c, nil
	case <-s.m.http.closed:
		return nil, net.ErrClosed
	}
}
func (s *StreamLayer) Close() error   { return nil } // the mux closes the listener
func (s *StreamLayer) Addr() net.Addr { return s.m.http.addr }
func (s *StreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return s.d.Dial(ctx, string(address), ALPNRaft)
}

// IDProvider resolves the Raft addresses: they are the node IDs.
type IDProvider struct{}

func (IDProvider) ServerAddr(id raft.ServerID) (raft.ServerAddress, error) {
	return raft.ServerAddress(id), nil
}

// Result is the answer of the leader to a forwarded entry.
type Result struct {
	Index   uint64 `json:"index"`
	Skipped bool   `json:"skipped,omitempty"`
	Reason  string `json:"reason,omitempty"` // a rejection of the FSM
	Error   string `json:"error,omitempty"`  // another error (for example: not the leader)
}

// maxEntry is the size limit of a forwarded entry.
const maxEntry = 4 << 20

func writeFrame(w io.Writer, b []byte) error {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > maxEntry {
		return nil, fmt.Errorf("cluster: frame of %d bytes", size)
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}

// ServeForward answers forwarded entries with apply (on the leader) until ctx ends. The entry has the original
// signatures; the FSM checks them on each node (plans/02), so the follower is not trusted.
func (m *Mux) ServeForward(ctx context.Context, apply func(context.Context, []byte) Result) {
	for {
		var c net.Conn
		select {
		case c = <-m.forward:
		case <-ctx.Done():
			return
		case <-m.http.closed:
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			entry, err := readFrame(c)
			if err != nil {
				return
			}
			b, _ := json.Marshal(apply(ctx, entry))
			_ = writeFrame(c, b)
		}()
	}
}

// Forward sends an entry to the leader and returns its result.
func (d *Dialer) Forward(ctx context.Context, leader string, entry []byte) (Result, error) {
	c, err := d.Dial(ctx, leader, ALPNForward)
	if err != nil {
		return Result{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if err := writeFrame(c, entry); err != nil {
		return Result{}, err
	}
	b, err := readFrame(c)
	if err != nil {
		return Result{}, err
	}
	var r Result
	return r, json.Unmarshal(b, &r)
}

type chanListener struct {
	ch     chan net.Conn
	addr   net.Addr
	closed chan struct{}
	once   sync.Once
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

// ServeAttest answers the requests for the attestation of a checkpoint (ADR-0042) with get until ctx ends: the
// request is the index (8 bytes), the answer is the signed attestation of this node, or an empty frame.
func (m *Mux) ServeAttest(ctx context.Context, get func(index uint64) []byte) {
	for {
		var c net.Conn
		select {
		case c = <-m.attest:
		case <-ctx.Done():
			return
		case <-m.http.closed:
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			req, err := readFrame(c)
			if err != nil || len(req) != 8 {
				return
			}
			_ = writeFrame(c, get(binary.BigEndian.Uint64(req)))
		}()
	}
}

// Attestation asks the node for its attestation of the checkpoint (nil: it has none).
func (d *Dialer) Attestation(ctx context.Context, nodeID string, index uint64) ([]byte, error) {
	c, err := d.Dial(ctx, nodeID, ALPNAttest)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(c, binary.BigEndian.AppendUint64(nil, index)); err != nil {
		return nil, err
	}
	b, err := readFrame(c)
	if err != nil || len(b) == 0 {
		return nil, err
	}
	return b, nil
}

// ServeFresh answers the requests for a signature of a freshness statement (ADR-0043) with answer until ctx ends:
// the request is the body of the statement, the answer the signed statement of this node, or an empty frame.
func (m *Mux) ServeFresh(ctx context.Context, answer func(body []byte) []byte) {
	m.serveSign(ctx, m.fresh, answer)
}

// ServeCredentialKey answers the requests for a signature of a statement of the credential key (ADR-0078) as
// ServeFresh.
func (m *Mux) ServeCredentialKey(ctx context.Context, answer func(body []byte) []byte) {
	m.serveSign(ctx, m.credKey, answer)
}

// ServeAttachments answers the requests for a signature of a statement of the attachments (plan 60 §3.4) as
// ServeFresh.
func (m *Mux) ServeAttachments(ctx context.Context, answer func(body []byte) []byte) {
	m.serveSign(ctx, m.attach, answer)
}

// ServeAdminSession answers the requests for a signature of a statement of a session of an admin (plan 65 §5) as
// ServeFresh.
func (m *Mux) ServeAdminSession(ctx context.Context, answer func(body []byte) []byte) {
	m.serveSign(ctx, m.admin, answer)
}

// maxReportFrame is the largest forwarded report (plan 65 §3.3: a report has at most 64 KiB, and the user ID).
const maxReportFrame = 72 << 10

// ServeReport takes the anonymous reports of other nodes (plan 65 §3.6) with take until ctx ends; the answer is one
// byte: 1 taken, 0 not.
func (m *Mux) ServeReport(ctx context.Context, take func(body []byte) bool) {
	for {
		var c net.Conn
		select {
		case c = <-m.report:
		case <-ctx.Done():
			return
		case <-m.http.closed:
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			req, err := readFrame(c)
			if err != nil || len(req) == 0 || len(req) > maxReportFrame {
				return
			}
			answer := []byte{0}
			if take(req) {
				answer[0] = 1
			}
			_ = writeFrame(c, answer)
		}()
	}
}

// ForwardReport sends an anonymous report to the leader (plan 65 §3.6).
func (d *Dialer) ForwardReport(ctx context.Context, leader string, body []byte) error {
	if len(body) > maxReportFrame {
		return fmt.Errorf("cluster: a report of %d bytes", len(body))
	}
	c, err := d.Dial(ctx, leader, ALPNReport)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(c, body); err != nil {
		return err
	}
	b, err := readFrame(c)
	if err != nil {
		return err
	}
	if len(b) != 1 || b[0] != 1 {
		return errors.New("cluster: the leader did not take the report")
	}
	return nil
}

// serveSign answers the requests on ch: the request is a body, the answer the signed body of this node, or an empty
// frame.
func (m *Mux) serveSign(ctx context.Context, ch chan net.Conn, answer func(body []byte) []byte) {
	for {
		var c net.Conn
		select {
		case c = <-ch:
		case <-ctx.Done():
			return
		case <-m.http.closed:
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			req, err := readFrame(c)
			if err != nil || len(req) == 0 || len(req) > 1024 {
				return
			}
			_ = writeFrame(c, answer(req))
		}()
	}
}

// Freshness asks the node to sign the freshness statement body (nil: it does not sign).
func (d *Dialer) Freshness(ctx context.Context, nodeID string, body []byte) ([]byte, error) {
	return d.askSign(ctx, nodeID, ALPNFresh, body)
}

// CredentialKey asks the node to sign the body of a statement of the credential key (nil: it does not sign).
func (d *Dialer) CredentialKey(ctx context.Context, nodeID string, body []byte) ([]byte, error) {
	return d.askSign(ctx, nodeID, ALPNCredKey, body)
}

// Attachments asks the node to sign the body of a statement of the attachments (nil: it does not sign).
func (d *Dialer) Attachments(ctx context.Context, nodeID string, body []byte) ([]byte, error) {
	return d.askSign(ctx, nodeID, ALPNAttach, body)
}

// AdminSession asks the node to sign the body of a statement of a session of an admin (nil: it does not sign).
func (d *Dialer) AdminSession(ctx context.Context, nodeID string, body []byte) ([]byte, error) {
	return d.askSign(ctx, nodeID, ALPNAdminSession, body)
}

func (d *Dialer) askSign(ctx context.Context, nodeID, alpn string, body []byte) ([]byte, error) {
	c, err := d.Dial(ctx, nodeID, alpn)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(c, body); err != nil {
		return nil, err
	}
	b, err := readFrame(c)
	if err != nil || len(b) == 0 {
		return nil, err
	}
	return b, nil
}
