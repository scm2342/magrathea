package k8sproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/service"
	"go.yaml.in/yaml/v3"
)

// dialer connects to the backend.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

type netDialer struct{}

func (netDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, address)
}

// nebulaRun is Nebula with the user-space stack and the listeners of the ports.
type nebulaRun struct {
	c          *config.C
	ctrl       *nebula.Control
	svc        *service.Service
	lighthouse []netip.Addr
	wg         sync.WaitGroup
	listeners  []net.Listener
}

// nebulaYAML is the Nebula configuration of the proxy: the configuration of the node, checked for a device
// (nebulacfg, ADR-0043), with the CA bundle of the verified manifest, the certificate and the key inline, without the
// control socket and the interface (the user-space stack).
func (p *Proxy) nebulaYAML() (string, []netip.Addr, error) {
	p.mu.Lock()
	b, crt, chain, keys := p.bundle, p.cert, p.chain, p.keys
	p.mu.Unlock()
	cfg, err := nebulacfg.Parse(b.GetNebulaConfig())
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
	// The CA bundle of the verified manifest, not of the node (F09 of plan 30).
	ca := b.GetCaBundle()
	if chain != nil {
		if m := chain.CABundlePEM(); len(m) > 0 {
			ca = m
		}
	}
	m["pki"].(map[string]any)["ca"] = string(ca)
	m["pki"].(map[string]any)["cert"] = string(crt)
	m["pki"].(map[string]any)["key"] = string(pki.MarshalNebulaPrivateKeyPEM(keys.Nebula))
	out, err := yaml.Marshal(m)
	return string(out), lighthouses, err
}

// start starts Nebula and the listeners of the ports.
func (p *Proxy) start() error {
	y, lighthouses, err := p.nebulaYAML()
	if err != nil {
		return err
	}
	c := config.NewC(p.log)
	if err := c.LoadString(y); err != nil {
		return fmt.Errorf("k8s proxy: the Nebula configuration: %w", err)
	}
	ctrl, err := nebula.Main(c, false, p.version, p.log, overlay.NewUserDeviceFromConfig)
	if err != nil {
		return fmt.Errorf("k8s proxy: nebula: %w", err)
	}
	svc, err := service.New(ctrl) // starts Nebula
	if err != nil {
		ctrl.Stop()
		return fmt.Errorf("k8s proxy: the user-space stack: %w", err)
	}
	n := &nebulaRun{c: c, ctrl: ctrl, svc: svc, lighthouse: lighthouses}
	for _, port := range p.cfg.Ports {
		if port.Protocol != "tcp" {
			p.log.Warn("not supported: only TCP (ProtocolNotSupported)", "protocol", port.Protocol, "port", port.Port)
			continue
		}
		l, err := svc.Listen("tcp", ":"+strconv.Itoa(int(port.Port)))
		if err != nil {
			n.close()
			return fmt.Errorf("k8s proxy: listen on port %d: %w", port.Port, err)
		}
		n.listeners = append(n.listeners, l)
		backend := net.JoinHostPort(p.cfg.Backend, strconv.Itoa(int(port.Target)))
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			p.serve(l, backend)
		}()
	}
	p.mu.Lock()
	p.nebula = n
	p.mu.Unlock()
	p.log.Info("nebula runs", "ports", len(n.listeners))
	return nil
}

// reload gives Nebula the current certificate and configuration.
func (p *Proxy) reload() error {
	p.mu.Lock()
	n := p.nebula
	p.mu.Unlock()
	if n == nil {
		return errors.New("k8s proxy: nebula does not run")
	}
	y, lighthouses, err := p.nebulaYAML()
	if err != nil {
		return err
	}
	if r := n.c.ReloadConfigString(y); r.Err != nil {
		return r.Err
	}
	p.mu.Lock()
	n.lighthouse = lighthouses
	p.mu.Unlock()
	return nil
}

// stop stops the listeners and Nebula.
func (p *Proxy) stop() {
	p.mu.Lock()
	n := p.nebula
	p.nebula = nil
	p.mu.Unlock()
	if n != nil {
		n.close()
	}
}

func (n *nebulaRun) close() {
	for _, l := range n.listeners {
		_ = l.Close()
	}
	_ = n.svc.Close()
	n.wg.Wait()
}

// lighthouseUp reports whether a lighthouse has a tunnel (or the network has none).
func (n *nebulaRun) lighthouseUp() bool {
	if len(n.lighthouse) == 0 {
		return true
	}
	for _, h := range n.ctrl.ListHostmapHosts(false) {
		for _, a := range h.VpnAddrs {
			for _, l := range n.lighthouse {
				if a == l {
					return true
				}
			}
		}
	}
	return false
}

// serve accepts the connections of a port and connects each one to the backend.
func (p *Proxy) serve(l net.Listener, backend string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go p.forward(c, backend)
	}
}

// forward copies the data of a connection in both directions until both sides close.
func (p *Proxy) forward(c net.Conn, backend string) {
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	b, err := p.dial.DialContext(ctx, "tcp", backend)
	cancel()
	if err != nil {
		p.log.Info("the backend does not answer", "backend", backend, "error", err)
		return
	}
	defer b.Close()
	done := make(chan struct{}, 2)
	half := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go half(b, c)
	go half(c, b)
	<-done
	<-done
}
