package k8sproxy

import (
	"errors"
	"net"
	"net/netip"
	"strconv"

	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/pki"
)

// nebulaYAML is the Nebula configuration of the proxy (overlayproxy.NebulaYAML) with the CA bundle of the verified
// manifest, not of the node (F09 of plan 30).
func (p *Proxy) nebulaYAML() (string, []netip.Addr, error) {
	p.mu.Lock()
	b, crt, chain, keys := p.bundle, p.cert, p.chain, p.keys
	p.mu.Unlock()
	ca := b.GetCaBundle()
	if chain != nil {
		if m := chain.CABundlePEM(); len(m) > 0 {
			ca = m
		}
	}
	return overlayproxy.NebulaYAML(b.GetNebulaConfig(), ca, crt, pki.MarshalNebulaPrivateKeyPEM(keys.Nebula))
}

// start starts Nebula and the listeners of the TCP ports.
func (p *Proxy) start() error {
	y, lighthouses, err := p.nebulaYAML()
	if err != nil {
		return err
	}
	var ports []overlayproxy.Port
	for _, port := range p.cfg.Ports {
		if port.Protocol != "tcp" {
			p.log.Warn("not supported: only TCP (ProtocolNotSupported)", "protocol", port.Protocol, "port", port.Port)
			continue
		}
		ports = append(ports, overlayproxy.Port{Port: port.Port,
			Backend: net.JoinHostPort(p.cfg.Backend, strconv.Itoa(int(port.Target)))})
	}
	n, err := overlayproxy.Start(y, lighthouses, ports, p.fwd, p.version, p.log)
	if err != nil {
		return errors.New("k8s proxy: " + err.Error())
	}
	p.mu.Lock()
	p.nebula = n
	p.mu.Unlock()
	p.log.Info("nebula runs", "ports", n.Ports())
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
	return n.Reload(y, lighthouses)
}

// stop stops the listeners and Nebula.
func (p *Proxy) stop() {
	p.mu.Lock()
	n := p.nebula
	p.nebula = nil
	p.mu.Unlock()
	if n != nil {
		n.Close()
	}
}
