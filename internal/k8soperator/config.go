// Package k8soperator is the operator of a Kubernetes cluster (release 0.47, plan 56 §10, ADR-0085): it watches the
// Services with the class magrathea.io/lb, publishes them in Magrathea (K8sService with its ServiceAccount token and a
// session key), makes a proxy for each publication (a StatefulSet with its ServiceAccount, ConfigMap and
// NetworkPolicy in the proxy namespace), and copies the state into the status of each Service.
package k8soperator

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Class is the loadBalancerClass of the Services of Magrathea.
const Class = "magrathea.io/lb"

// Config is the configuration of the operator (the chart writes it into a ConfigMap).
type Config struct {
	Network struct {
		ID          string   `yaml:"id"`          // net_…
		Fingerprint string   `yaml:"fingerprint"` // hex: the network fingerprint (for the proxies)
		Endpoints   []string `yaml:"endpoints"`   // https://host:port of the server nodes
		Pins        []string `yaml:"pins"`        // hex: the TLS pins of the server nodes
	} `yaml:"network"`
	Cluster    string   `yaml:"cluster"`    // the ID of the cluster object (k8c_…)
	TokenFile  string   `yaml:"token_file"` // the projected token of the operator (the audience of the cluster)
	Namespaces []string `yaml:"namespaces"` // the namespaces of the Services; empty: all
	Proxy      struct {
		Image           string `yaml:"image"`             // the image of the proxies (the image of the operator)
		ImagePullPolicy string `yaml:"image_pull_policy"` // default IfNotPresent
		Resources       any    `yaml:"resources"`         // the resources of the proxy container
	} `yaml:"proxy"`
	// Gateway is the Gateway API (plan 59 §3.2, §3.4): api reads the routes (the chart value gatewayAPI.enabled
	// gives the rights); the labels of the gateway controller on the Service of a Gateway (default: Envoy Gateway).
	Gateway struct {
		API            bool   `yaml:"api"`
		NameLabel      string `yaml:"name_label"`
		NamespaceLabel string `yaml:"namespace_label"`
	} `yaml:"gateway"`
	Health string        `yaml:"health"` // the address of /healthz and /readyz; default :8081
	Resync time.Duration `yaml:"resync"` // the full comparison; default 5m
}

// DefaultTokenFile is the path of the projected token in the pod of the operator.
const DefaultTokenFile = "/var/run/secrets/magrathea/token"

// LoadConfig reads and checks a configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("k8s operator: %s: %w", path, err)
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
	if c.Gateway.NameLabel == "" {
		c.Gateway.NameLabel = defGatewayNameLabel
	}
	if c.Gateway.NamespaceLabel == "" {
		c.Gateway.NamespaceLabel = defGatewayNamespaceLabel
	}
	if c.Health == "" {
		c.Health = ":8081"
	}
	if c.Resync == 0 {
		c.Resync = 5 * time.Minute
	}
	if c.Proxy.ImagePullPolicy == "" {
		c.Proxy.ImagePullPolicy = "IfNotPresent"
	}
	if c.Proxy.Resources == nil {
		c.Proxy.Resources = map[string]any{"requests": map[string]any{"cpu": "10m", "memory": "32Mi"},
			"limits": map[string]any{"memory": "128Mi"}}
	}
	if fp, err := hex.DecodeString(c.Network.Fingerprint); err != nil || len(fp) != 32 {
		return errors.New("network.fingerprint: the network fingerprint (64 hex digits)")
	}
	if _, err := c.pins(); err != nil {
		return err
	}
	switch {
	case !strings.HasPrefix(c.Network.ID, "net_"):
		return fmt.Errorf("network.id %q: the ID of the network (net_…)", c.Network.ID)
	case len(c.Network.Endpoints) == 0:
		return errors.New("network.endpoints: at least one server node")
	case slices.ContainsFunc(c.Network.Endpoints, notHTTPS):
		return errors.New("network.endpoints: only https://<host>:<port>")
	case !strings.HasPrefix(c.Cluster, "k8c_"):
		return fmt.Errorf("cluster %q: the ID of the cluster object (k8c_…)", c.Cluster)
	case c.Proxy.Image == "":
		return errors.New("proxy.image: the image of the proxies")
	case c.Resync < time.Minute:
		return errors.New("resync: at least 1m")
	}
	return nil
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
