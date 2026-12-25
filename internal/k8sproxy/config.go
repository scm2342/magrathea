// Package k8sproxy is the proxy of a Kubernetes Service (release 0.47, plan 56 §9, ADR-0085): the device of one
// publication. One process has the agent part (the enrollment with the ServiceAccount token, the renewal, the
// configuration) and Nebula with the user-space stack: the proxy accepts TCP connections to the ports of the Service on
// its overlay address and connects them to the backend (the ClusterIP of the Service). It needs no network capability.
package k8sproxy

import (
	"encoding/hex"
	"net"
	"strconv"

	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/overlayproxy"

	"go.yaml.in/yaml/v3"
)

// Config is the configuration of a proxy (the operator writes it into a ConfigMap; plan 56 §10).
type Config struct {
	Network struct {
		Fingerprint string   `yaml:"fingerprint"` // hex: the network fingerprint (manifest version 1)
		Endpoints   []string `yaml:"endpoints"`   // https://host:port of the server nodes
		Pins        []string `yaml:"pins"`        // hex: the TLS pins of the server nodes for the first call
	} `yaml:"network"`
	Publication string `yaml:"publication"` // the ID of the publication (k8p_…)
	TokenFile   string `yaml:"token_file"`  // the projected ServiceAccount token (the audience of the cluster)
	Backend     string `yaml:"backend"`     // the host of the Service in the cluster (its ClusterIP or DNS name)
	Ports       []Port `yaml:"ports"`
	Keys        string `yaml:"keys"`   // memory (the default) or secret (plan 56 §9.3)
	Secret      string `yaml:"secret"` // keys secret: the Secret of the proxy in the namespace of the pod
	Health      string `yaml:"health"` // the address of /healthz and /readyz; default :8081
	// ProxyProtocol v2: the header of the PROXY protocol version 2 to the backend on each port (the annotation
	// magrathea.io/proxy-protocol, plan 59 §5); empty: no header.
	ProxyProtocol string `yaml:"proxy_protocol"`
}

// Port is a port of the Service: the proxy listens on Port on its overlay address and connects to Target (default:
// Port) of the backend. Only TCP (question 475).
type Port struct {
	Protocol string `yaml:"protocol"` // tcp (default)
	Port     uint16 `yaml:"port"`
	Target   uint16 `yaml:"target"`
}

// DefaultTokenFile is the path of the projected token in the pod of a proxy.
const DefaultTokenFile = "/var/run/secrets/magrathea/token"

// LoadConfig reads and checks a configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("k8s proxy: %s: %w", path, err)
	}
	return c, nil
}

// ParseConfig parses and checks a configuration; it sets the defaults.
func ParseConfig(b []byte) (*Config, error) {
	c := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	return c, c.check()
}

func (c *Config) check() error {
	if c.TokenFile == "" {
		c.TokenFile = DefaultTokenFile
	}
	if c.Keys == "" {
		c.Keys = "memory"
	}
	if c.Health == "" {
		c.Health = ":8081"
	}
	if _, err := c.fingerprint(); err != nil {
		return err
	}
	if _, err := c.pins(); err != nil {
		return err
	}
	switch {
	case len(c.Network.Endpoints) == 0:
		return errors.New("network.endpoints: at least one server node")
	case slices.ContainsFunc(c.Network.Endpoints, notHTTPS):
		return errors.New("network.endpoints: only https://<host>:<port>")
	case !strings.HasPrefix(c.Publication, "k8p_"):
		return fmt.Errorf("publication %q: the ID of a publication (k8p_…)", c.Publication)
	case c.Backend == "":
		return errors.New("backend: the host of the Service")
	case c.ProxyProtocol != "" && c.ProxyProtocol != "v2":
		return fmt.Errorf("proxy_protocol %q: v2 or empty", c.ProxyProtocol)
	case c.Keys != "memory" && c.Keys != "secret":
		return fmt.Errorf("keys %q: memory or secret", c.Keys)
	case c.Keys == "secret" && c.Secret == "":
		return errors.New("keys secret: secret, the name of the Secret of the proxy")
	case len(c.Ports) == 0:
		return errors.New("ports: at least one port")
	}
	for i := range c.Ports {
		p := &c.Ports[i]
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Target == 0 {
			p.Target = p.Port
		}
		if p.Port == 0 {
			return fmt.Errorf("ports[%d]: no port", i)
		}
	}
	return nil
}

func (c *Config) fingerprint() ([]byte, error) {
	fp, err := hex.DecodeString(c.Network.Fingerprint)
	if err != nil || len(fp) != 32 {
		return nil, errors.New("network.fingerprint: the network fingerprint (64 hex digits)")
	}
	return fp, nil
}

func (c *Config) pins() ([][]byte, error) {
	var out [][]byte
	for _, p := range c.Network.Pins {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("network.pins: %q is not a pin (64 hex digits)", p)
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, errors.New("network.pins: at least one pin")
	}
	return out, nil
}

// notHTTPS reports whether an endpoint is not an https URL with a host (S-352).
func notHTTPS(e string) bool {
	u, err := url.Parse(e)
	return err != nil || u.Scheme != "https" || u.Host == ""
}

// forwardPorts returns the TCP ports of the forwarder with their backends.
func (c *Config) forwardPorts() []overlayproxy.Port {
	var out []overlayproxy.Port
	for _, port := range c.Ports {
		if port.Protocol == "tcp" {
			// Plan 66 §5: with the annotation, the header is signed when the bundle has the table and the proxy a
			// statement (Forwarder.Writer); else it has only the addresses.
			out = append(out, overlayproxy.Port{Port: port.Port,
				Backend: net.JoinHostPort(c.Backend, strconv.Itoa(int(port.Target))), ProxyProtocol: c.ProxyProtocol == "v2",
				Signed: c.ProxyProtocol == "v2"})
		}
	}
	return out
}
