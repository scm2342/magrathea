// Package overlayproxy has the generic parts of a proxy that answers in the overlay for a backend (plan 61 §8): Nebula
// in user space with a listener for each port, and the forwarder to the backend. It has no credentials and makes no
// call to a server node: the caller gives the Nebula configuration of the node, the CA bundle, the certificate and the
// key. The proxy of a Kubernetes Service (internal/k8sproxy, plan 56) and the proxy of a service of a device (plan 61)
// use it.
package overlayproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/callertable"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/service"
	"go.yaml.in/yaml/v3"
)

// Dialer connects to the backend.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type netDialer struct{}

func (netDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, address)
}

// NebulaYAML is the Nebula configuration of a proxy: the configuration of the node, checked for a device (nebulacfg,
// ADR-0043), with the CA bundle, the certificate and the key (PEM) inline, without the control socket and the
// interface (the user-space stack). It also returns the addresses of the lighthouses.
func NebulaYAML(nodeConfig, ca, cert, keyPEM []byte) (string, []netip.Addr, error) {
	cfg, err := nebulacfg.Parse(nodeConfig)
	if err != nil {
		return "", nil, err
	}
	if err := cfg.CheckDevice(); err != nil {
		return "", nil, fmt.Errorf("the Nebula configuration of the node: %w", err)
	}
	var lighthouses []netip.Addr
	for _, h := range cfg.Lighthouse.Hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			lighthouses = append(lighthouses, a)
		}
	}
	clean, err := cfg.Marshal()
	if err != nil {
		return "", nil, err
	}
	full, err := generation.Complete(clean, generation.Local{CA: "-", Cert: "-", Key: "-"})
	if err != nil {
		return "", nil, err
	}
	m := map[string]any{}
	if err := yaml.Unmarshal(full, &m); err != nil {
		return "", nil, err
	}
	delete(m, "local_api")
	delete(m, "tun")
	m["pki"].(map[string]any)["ca"] = string(ca)
	m["pki"].(map[string]any)["cert"] = string(cert)
	m["pki"].(map[string]any)["key"] = string(keyPEM)
	out, err := yaml.Marshal(m)
	return string(out), lighthouses, err
}

// Port is one port of a proxy: the TCP port in the overlay and the backend (host:port). ProxyProtocol sends the
// header of the PROXY protocol version 2 to the backend at the start of each connection (plan 59 §5): the overlay
// address and port of the client and of the proxy. The address is for logs, not a control.
type Port struct {
	Port          uint16
	Backend       string
	ProxyProtocol bool
	// Unix: the backend is on a unix socket (plan 64 §4): Forwarder.Unix gives the connection, and the backend gets
	// the PROXY header with the identity of the caller (Forwarder.Caller).
	Unix bool
	// Signed: the backend is on TCP and gets the PROXY header with the identity of the caller (Forwarder.Caller) with
	// the version 1 and the signature 0xE1 of Forwarder.Writer (plan 66 §5, ADR-0097). Without a writer (no statement
	// yet), the header has only the addresses: a verifier refuses it.
	Signed bool
}

// Nebula is Nebula with the user-space stack and the listeners of the ports.
type Nebula struct {
	c         *config.C
	ctrl      *nebula.Control
	svc       *service.Service
	wg        sync.WaitGroup
	listeners []net.Listener

	mu         sync.Mutex
	lighthouse []netip.Addr
}

// Start starts Nebula with the configuration of NebulaYAML and a listener for each port; the forwarder connects each
// connection to the backend of its port.
func Start(yamlText string, lighthouses []netip.Addr, ports []Port, fwd *Forwarder, version string,
	log *slog.Logger) (*Nebula, error) {
	c := config.NewC(log)
	if err := c.LoadString(yamlText); err != nil {
		return nil, fmt.Errorf("the Nebula configuration: %w", err)
	}
	ctrl, err := nebula.Main(c, false, version, log, overlay.NewUserDeviceFromConfig)
	if err != nil {
		return nil, fmt.Errorf("nebula: %w", err)
	}
	svc, err := service.New(ctrl) // starts Nebula
	if err != nil {
		ctrl.Stop()
		return nil, fmt.Errorf("the user-space stack: %w", err)
	}
	n := &Nebula{c: c, ctrl: ctrl, svc: svc, lighthouse: lighthouses}
	for _, port := range ports {
		l, err := svc.Listen("tcp", ":"+strconv.Itoa(int(port.Port)))
		if err != nil {
			n.Close()
			return nil, fmt.Errorf("listen on port %d: %w", port.Port, err)
		}
		n.listeners = append(n.listeners, l)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			fwd.Serve(l, port)
		}()
	}
	return n, nil
}

// Reload gives Nebula a new configuration of NebulaYAML (a new certificate, a new configuration of the node).
func (n *Nebula) Reload(yamlText string, lighthouses []netip.Addr) error {
	if n == nil {
		return errors.New("nebula does not run")
	}
	if r := n.c.ReloadConfigString(yamlText); r.Err != nil {
		return r.Err
	}
	n.mu.Lock()
	n.lighthouse = lighthouses
	n.mu.Unlock()
	return nil
}

// Listen opens a listener on a TCP port of the overlay; the caller accepts the connections itself (plan 73 §7). Close
// also closes it.
func (n *Nebula) Listen(port uint16) (net.Listener, error) {
	if port == 0 {
		return nil, errors.New("listen: port 0")
	}
	l, err := n.svc.Listen("tcp", ":"+strconv.Itoa(int(port)))
	if err != nil {
		return nil, fmt.Errorf("listen on port %d: %w", port, err)
	}
	n.mu.Lock()
	n.listeners = append(n.listeners, l)
	n.mu.Unlock()
	return l, nil
}

// Close stops the listeners and Nebula.
func (n *Nebula) Close() {
	n.mu.Lock()
	listeners := n.listeners
	n.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}
	_ = n.svc.Close()
	n.wg.Wait()
}

// PeerCert returns the certificate of the tunnel of an overlay address (the primary tunnel; nil: none).
func (n *Nebula) PeerCert(a netip.Addr) cert.Certificate {
	if n == nil || n.ctrl == nil {
		return nil
	}
	return n.ctrl.GetCertByVpnIp(a)
}

// Ports returns the number of the listeners.
func (n *Nebula) Ports() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.listeners)
}

// LighthouseUp reports whether a lighthouse has a tunnel (or the network has none).
func (n *Nebula) LighthouseUp() bool {
	n.mu.Lock()
	lighthouses := n.lighthouse
	n.mu.Unlock()
	if len(lighthouses) == 0 {
		return true
	}
	for _, h := range n.ctrl.ListHostmapHosts(false) {
		for _, a := range h.VpnAddrs {
			for _, l := range lighthouses {
				if a == l {
					return true
				}
			}
		}
	}
	return false
}

// The defaults of the limits of the forwarder (S-339 of SR-2026-12-15).
const (
	DefaultMaxConns = 1024             // the open connections of a proxy (all ports)
	DefaultIdle     = 30 * time.Minute // a connection without data in both directions ends
)

// Forwarder connects the connections of the ports to their backends, with a limit of the open connections of all
// ports and an idle time. The zero values of the fields are the defaults.
type Forwarder struct {
	Dial     Dialer // nil: a TCP connection with a timeout of 10 s
	MaxConns int
	Idle     time.Duration
	Log      *slog.Logger
	// Unix gives the connection to the backend of a port on a unix socket (plan 64 §4: the supervisor connects).
	Unix func(ctx context.Context, port uint16) (net.Conn, error)
	// Caller gives the identity of the caller of a remote overlay address (plan 64 §6); never nil for a port on a
	// unix socket: at least the kind unknown.
	Caller func(remote netip.Addr) *serviceid.Identity
	// Writer gives the writer of the signed header (the statement and the signing key of the proxy) for a port with
	// Signed; nil, or a nil writer: no statement yet.
	Writer func() *signed.Writer
	// IdentityOn reports whether the identity of the caller is on for the ports with Signed (nil: on). Off (only the
	// annotation of the PROXY protocol): the header has only the addresses, and no warning (S-531).
	IdentityOn func() bool
	// Now is the clock of the signed header (nil: time.Now).
	Now func() time.Time

	mu    sync.Mutex
	conns int
	// warnAt is the time of the last warning "no statement", warnLeft the connections without a line since then
	// (S-531: at most one line in a minute).
	warnAt   time.Time
	warnLeft int
	tracked  map[*tracked]bool // the connections that got an identity (a unix socket or a signed header)
}

// tracked is an open connection to a backend that got an identity: the identity that the backend got (plan 64 §6).
type tracked struct {
	remote netip.Addr
	sent   []byte // the JSON of the identity (without the addresses)
	close  func()
}

// identityKey is the content of an identity that the backend got (the addresses are not part of it).
func identityKey(id *serviceid.Identity) []byte {
	b, _ := json.Marshal(id)
	return b
}

// Recheck computes the identity of each open connection that got an identity again (after a new table and firewall,
// plan 64 §6; also after a reload of Nebula that failed) and closes each connection whose identity changed.
func (f *Forwarder) Recheck() {
	if f.Caller == nil {
		return
	}
	f.mu.Lock()
	var all []*tracked
	for t := range f.tracked {
		all = append(all, t)
	}
	f.mu.Unlock()
	for _, t := range all {
		if !bytes.Equal(identityKey(f.Caller(t.remote)), t.sent) {
			f.Log.Info("a connection closed: the identity of the caller changed", "caller", t.remote)
			t.close()
		}
	}
}

// Serve accepts the connections of a port and connects each one to the backend. Over the limit of open connections,
// a connection ends at once.
func (f *Forwarder) Serve(l net.Listener, port Port) {
	most := f.MaxConns
	if most <= 0 {
		most = DefaultMaxConns
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		full := f.conns >= most
		if !full {
			f.conns++
		}
		f.mu.Unlock()
		if full {
			f.Log.Warn("connection refused: the proxy has its maximum of open connections", "max", most)
			_ = c.Close()
			continue
		}
		go func() {
			defer func() {
				f.mu.Lock()
				f.conns--
				f.mu.Unlock()
			}()
			f.forward(c, port)
		}()
	}
}

// forward copies the data of a connection in both directions until both sides close, or until no data came in
// either direction for the idle time.
func (f *Forwarder) forward(c net.Conn, port Port) {
	defer c.Close()
	backend := port.Backend
	dial := f.Dial
	if dial == nil {
		dial = netDialer{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	var b net.Conn
	var err error
	if port.Unix {
		if f.Unix == nil || f.Caller == nil {
			err = errors.New("no connector of unix sockets")
		} else {
			b, err = f.Unix(ctx, port.Port)
		}
	} else {
		b, err = dial.DialContext(ctx, "tcp", backend)
	}
	cancel()
	if err != nil {
		f.Log.Info("the backend does not answer", "backend", backend, "port", port.Port, "error", err)
		return
	}
	defer b.Close()
	switch {
	case port.Unix || port.Signed:
		// Plan 64 §5: the header with the identity, always (also the kind unknown); plan 66 §5: signed on TCP.
		src, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		dst, _ := netip.ParseAddrPort(c.LocalAddr().String())
		var w *signed.Writer
		if port.Signed && f.Writer != nil {
			w = f.Writer()
		}
		if port.Signed && w == nil {
			f.warnNoStatement(port.Port)
			if !f.writeHeader(b, port, proxyHeader(c.RemoteAddr(), c.LocalAddr())) {
				return
			}
			break
		}
		id := f.Caller(src.Addr().Unmap())
		hdr, err := f.header(port, w, src, dst, b, id)
		if err != nil { // over the limit, or a value that the format refuses: the kind unknown
			f.Log.Warn("the identity of the caller is not valid; the backend gets the kind unknown", "error", err)
			id = &serviceid.Identity{V: serviceid.Version, Network: id.Network, Service: id.Service,
				Kind: serviceid.KindUnknown}
			if hdr, err = f.header(port, w, src, dst, b, id); err != nil {
				f.Log.Warn("no PROXY header for the backend; the connection ends", "error", err)
				return
			}
		}
		if !f.writeHeader(b, port, hdr) {
			return
		}
		t := &tracked{remote: src.Addr().Unmap(), sent: identityKey(id), close: func() { _ = c.Close(); _ = b.Close() }}
		f.mu.Lock()
		if f.tracked == nil {
			f.tracked = map[*tracked]bool{}
		}
		f.tracked[t] = true
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			delete(f.tracked, t)
			f.mu.Unlock()
		}()
		// A new table between the header and the record: the same rule as Recheck.
		if !bytes.Equal(identityKey(f.Caller(t.remote)), t.sent) {
			return
		}
	case port.ProxyProtocol:
		if !f.writeHeader(b, port, proxyHeader(c.RemoteAddr(), c.LocalAddr())) {
			return
		}
	}
	idle := f.Idle
	if idle <= 0 {
		idle = DefaultIdle
	}
	// Each read in either direction moves the deadline of both reads.
	touch := func() {
		t := time.Now().Add(idle)
		_ = c.SetReadDeadline(t)
		_ = b.SetReadDeadline(t)
	}
	touch()
	done := make(chan struct{}, 2)
	half := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				touch()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go half(b, c)
	go half(c, b)
	<-done // a half close keeps the other direction until its end or the idle time (the same deadline)
	<-done
}

// header returns the PROXY header with the identity id for a unix socket backend, or the signed header of w for the
// TCP connection b (plan 66 §5: src and dst of the signed bytes are the addresses of b).
func (f *Forwarder) header(port Port, w *signed.Writer, caller, service netip.AddrPort, b net.Conn,
	id *serviceid.Identity) ([]byte, error) {
	if !port.Signed {
		return serviceid.Header(caller, service, id)
	}
	from, err1 := netip.ParseAddrPort(b.LocalAddr().String())
	to, err2 := netip.ParseAddrPort(b.RemoteAddr().String())
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("the addresses of the connection to the backend: %v %v", b.LocalAddr(), b.RemoteAddr())
	}
	now := time.Now
	if f.Now != nil {
		now = f.Now
	}
	return w.Header(signed.Conn{Caller: caller, Service: service, Src: from, Dst: to, Time: now()}, id)
}

// writeHeader writes a header to the backend with a deadline; false: the connection ends.
func (f *Forwarder) writeHeader(b net.Conn, port Port, hdr []byte) bool {
	_ = b.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := b.Write(hdr); err != nil {
		f.Log.Info("the PROXY header to the backend", "backend", port.Backend, "port", port.Port, "error", err)
		return false
	}
	_ = b.SetWriteDeadline(time.Time{})
	return true
}

// proxySig is the signature of the PROXY protocol version 2.
const proxySig = "\r\n\r\n\x00\r\nQUIT\n"

// proxyHeader returns the header of the PROXY protocol version 2 for a TCP connection from src to dst (plan 59 §5).
// For other addresses, or two families, it is the command LOCAL without addresses.
func proxyHeader(src, dst net.Addr) []byte {
	local := append([]byte(proxySig), 0x20, 0x00, 0x00, 0x00)
	s, err1 := netip.ParseAddrPort(src.String())
	d, err2 := netip.ParseAddrPort(dst.String())
	if err1 != nil || err2 != nil {
		return local
	}
	fam, addrs := serviceid.AddressBlock(s, d) // plan 74 ID-12: one address block
	if fam == 0 {
		return local
	}
	out := append([]byte(proxySig), 0x21, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(addrs)))
	return append(out, addrs...)
}

// noStatementWarn is the shortest time between two warnings "no statement" (S-531).
const noStatementWarn = time.Minute

// warnNoStatement logs that a port with Signed has no statement: only when the identity is on, and at most once in
// noStatementWarn, with the number of the connections since the last line.
func (f *Forwarder) warnNoStatement(port uint16) {
	if f.IdentityOn != nil && !f.IdentityOn() {
		return
	}
	now := time.Now()
	f.mu.Lock()
	if !f.warnAt.IsZero() && now.Sub(f.warnAt) < noStatementWarn {
		f.warnLeft++
		f.mu.Unlock()
		return
	}
	left := f.warnLeft
	f.warnAt, f.warnLeft = now, 0
	f.mu.Unlock()
	f.Log.Warn("no statement of the signing key yet: the backend gets the PROXY header without the identity",
		"port", port, "not_logged", left)
}

// CallerOf is the identity of a caller from a remote overlay address (plan 64 §6; the one wrapper of
// callertable.Lookup, plan 74 ID-12): the entry of the table, confirmed by peer, the certificate of the tunnel (nil:
// none; Nebula.Peer gives it). Without a table, the kind unknown with network and service: a device service gives
// none (a header of a unix socket backend then fails, and the connection ends), a Kubernetes proxy the network, and an
// instance of a workload class (plan 73 §6) the network and the class.
func CallerOf(t *callertable.IdentityTable, peer *callertable.PeerCert, remote netip.Addr, network,
	service string) *serviceid.Identity {
	if t == nil {
		return &serviceid.Identity{V: serviceid.Version, Kind: serviceid.KindUnknown, Network: network, Service: service}
	}
	return t.Lookup(remote, peer)
}

// Peer returns the certificate of the tunnel of a remote overlay address for callertable.Lookup (nil: none, or n is
// nil).
func (n *Nebula) Peer(remote netip.Addr) *callertable.PeerCert {
	return peerOf(n.PeerCert(remote))
}

// peerOf is what the proxy knows of a certificate: the name, the key, the groups, and for the path of the certificate
// (plan 77 §4.1) its networks and unsafe networks (nil: no certificate).
func peerOf(c cert.Certificate) *callertable.PeerCert {
	if c == nil {
		return nil
	}
	return &callertable.PeerCert{Name: c.Name(), Key: c.PublicKey(), Groups: c.Groups(), Networks: c.Networks(),
		UnsafeNetworks: c.UnsafeNetworks()}
}
