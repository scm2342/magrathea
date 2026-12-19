// Package overlayproxy has the generic parts of a proxy that answers in the overlay for a backend (plan 61 §8): Nebula
// in user space with a listener for each port, and the forwarder to the backend. It has no credentials and makes no
// call to a server node: the caller gives the Nebula configuration of the node, the CA bundle, the certificate and the
// key. The proxy of a Kubernetes Service (internal/k8sproxy, plan 56) and the proxy of a service of a device (plan 61)
// use it.
package overlayproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/slackhq/nebula"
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

// Port is one port of a proxy: the TCP port in the overlay and the backend (host:port).
type Port struct {
	Port    uint16
	Backend string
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
			fwd.Serve(l, port.Backend)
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

// Close stops the listeners and Nebula.
func (n *Nebula) Close() {
	for _, l := range n.listeners {
		_ = l.Close()
	}
	_ = n.svc.Close()
	n.wg.Wait()
}

// Ports returns the number of the listeners.
func (n *Nebula) Ports() int { return len(n.listeners) }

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

	mu    sync.Mutex
	conns int
}

// Serve accepts the connections of a port and connects each one to the backend. Over the limit of open connections,
// a connection ends at once.
func (f *Forwarder) Serve(l net.Listener, backend string) {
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
			f.forward(c, backend)
		}()
	}
}

// forward copies the data of a connection in both directions until both sides close, or until no data came in
// either direction for the idle time.
func (f *Forwarder) forward(c net.Conn, backend string) {
	defer c.Close()
	dial := f.Dial
	if dial == nil {
		dial = netDialer{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	b, err := dial.DialContext(ctx, "tcp", backend)
	cancel()
	if err != nil {
		f.Log.Info("the backend does not answer", "backend", backend, "error", err)
		return
	}
	defer b.Close()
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
