package embed

import (
	"errors"
	"fmt"
	"net/netip"

	"go.yaml.in/yaml/v3"

	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/pki"
)

// instanceYAML is the Nebula configuration of an instance (plan 73 §5, DR-13): the configuration of the device
// (overlayproxy.NebulaYAML, with the CA bundle of the verified manifest), a random UDP port, and no answer to a packet
// with an unknown index (send_recv_error: never). A configuration with an outbound rule is refused: the compiler gives
// an instance none.
func (in *Instance) instanceYAML() (string, []netip.Addr, error) {
	in.mu.Lock()
	b, crt, chain, key := in.bundle, in.cert, in.chain, in.nebulaKey
	in.mu.Unlock()
	ca := b.GetCaBundle()
	if m := chain.CABundlePEM(); len(m) > 0 {
		ca = m
	}
	y, lighthouses, err := overlayproxy.NebulaYAML(b.GetNebulaConfig(), ca, crt, pki.MarshalNebulaPrivateKeyPEM(key))
	if err != nil {
		return "", nil, err
	}
	out, err := instanceDefaults(y)
	return out, lighthouses, err
}

// instanceDefaults sets the defaults of an instance in a Nebula configuration and refuses outbound rules.
func instanceDefaults(y string) (string, error) {
	m := map[string]any{}
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		return "", err
	}
	if fw, ok := m["firewall"].(map[string]any); ok {
		if out, ok := fw["outbound"].([]any); ok && len(out) > 0 {
			return "", fmt.Errorf("embed: the configuration has %d outbound rules; an instance has none", len(out))
		}
	}
	listen, _ := m["listen"].(map[string]any)
	if listen == nil {
		listen = map[string]any{}
	}
	listen["port"] = 0
	listen["send_recv_error"] = "never"
	m["listen"] = listen
	out, err := yaml.Marshal(m)
	return string(out), err
}

// start starts Nebula, then opens the listeners of the calls of Listen before the start.
func (in *Instance) start() error {
	y, lighthouses, err := in.instanceYAML()
	if err != nil {
		return err
	}
	n, err := overlayproxy.Start(y, lighthouses, nil, nil, in.cfg.Version, in.log)
	if err != nil {
		return errors.New("embed: " + err.Error())
	}
	in.mu.Lock()
	in.nebula = n
	pending := in.pending
	in.pending = nil
	in.mu.Unlock()
	for _, l := range pending { // Listen before the start (plan 73 DR-7)
		l.open(n)
	}
	in.log.Info("nebula runs", "listeners", len(pending))
	return nil
}

// reload gives Nebula the current certificate and configuration, then closes the connections whose caller changed.
func (in *Instance) reload() error {
	in.mu.Lock()
	n := in.nebula
	in.mu.Unlock()
	if n == nil {
		return errors.New("embed: nebula does not run")
	}
	y, lighthouses, err := in.instanceYAML()
	if err == nil {
		err = n.Reload(y, lighthouses)
	}
	in.recheck() // also after a reload that failed (plan 64 §6)
	return err
}
