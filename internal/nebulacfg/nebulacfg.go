// Package nebulacfg is the Nebula configuration that a server node makes for a host (plans/18), as a type. The
// server writes it; the agent reads it with an allowlist of the keys (ADR-0043, F28 of plan 30): an unknown key
// is refused, and the values are checked. The agent then writes only these settings (and its local ones) into
// nebula.yml, so that a node can not turn on other Nebula functions (for example sshd or a relay).
package nebulacfg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/scm2342/magrathea/internal/policy"
	"go.yaml.in/yaml/v3"
)

// Config is the Nebula configuration of the server for one host. The agent adds the paths of the keys and
// certificates, the control socket and the local settings (generation.Complete).
type Config struct {
	PKI struct {
		DisconnectInvalid bool     `yaml:"disconnect_invalid"`
		Blocklist         []string `yaml:"blocklist,omitempty"`
	} `yaml:"pki"`
	StaticHostMap map[string][]string `yaml:"static_host_map"`
	Lighthouse    struct {
		AmLighthouse bool     `yaml:"am_lighthouse"`
		Interval     int      `yaml:"interval"`
		Hosts        []string `yaml:"hosts"`
	} `yaml:"lighthouse"`
	Listen struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
	} `yaml:"listen"`
	Punchy struct {
		Punch   bool `yaml:"punch"`
		Respond bool `yaml:"respond"`
	} `yaml:"punchy"`
	Tun      *policy.Tun     `yaml:"tun,omitempty"` // the routes that the host can use (plans/24)
	Firewall policy.Firewall `yaml:"firewall"`
}

// Marshal returns the YAML of c.
func (c *Config) Marshal() ([]byte, error) { return yaml.Marshal(c) }

// Parse reads the configuration of a server: one YAML document with only the keys of Config.
func Parse(b []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	c := &Config{}
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("nebula configuration of the node: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("nebula configuration of the node: more than one YAML document")
	}
	return c, nil
}

var portRe = regexp.MustCompile(`^(any|[0-9]{1,5}(-[0-9]{1,5})?)$`)

// CheckDevice checks the values for a device (not a server node): not a lighthouse, a listen port of its own
// (0), the lighthouses in the static host map, and each value in its syntax.
func (c *Config) CheckDevice() error {
	if c.Lighthouse.AmLighthouse {
		return errors.New("a device is not a lighthouse")
	}
	if c.Listen.Port != 0 || (c.Listen.Host != "" && c.Listen.Host != "[::]") {
		return fmt.Errorf("listen %s:%d: a device listens on [::] with a random port", c.Listen.Host, c.Listen.Port)
	}
	if c.Lighthouse.Interval < 1 || c.Lighthouse.Interval > 3600 {
		return fmt.Errorf("lighthouse interval %d", c.Lighthouse.Interval)
	}
	for _, h := range c.Lighthouse.Hosts {
		if _, ok := c.StaticHostMap[h]; !ok {
			return fmt.Errorf("lighthouse %s is not in the static host map", h)
		}
	}
	for ip, eps := range c.StaticHostMap {
		if _, err := netip.ParseAddr(ip); err != nil {
			return fmt.Errorf("static host map: %q is not an address", ip)
		}
		for _, ep := range eps {
			host, port, err := net.SplitHostPort(ep)
			if p, perr := strconv.Atoi(port); err != nil || perr != nil || p < 1 || p > 65535 || host == "" {
				return fmt.Errorf("static host map: endpoint %q", ep)
			}
		}
	}
	for _, fp := range c.PKI.Blocklist {
		if b, err := hex.DecodeString(fp); err != nil || len(b) != 32 {
			return fmt.Errorf("blocklist: %q is not a fingerprint", fp)
		}
	}
	for _, rules := range [][]policy.FirewallRule{c.Firewall.Inbound, c.Firewall.Outbound} {
		for _, r := range rules {
			if err := checkRule(r); err != nil {
				return fmt.Errorf("firewall rule %s: %w", r, err)
			}
		}
	}
	if c.Tun != nil {
		for _, r := range c.Tun.UnsafeRoutes {
			if _, err := netip.ParsePrefix(r.Route); err != nil {
				return fmt.Errorf("unsafe route %q", r.Route)
			}
			if len(r.Via) == 0 {
				return fmt.Errorf("unsafe route %s: no gateway", r.Route)
			}
			for _, v := range r.Via {
				if _, err := netip.ParseAddr(v.Gateway); err != nil || v.Weight < 1 {
					return fmt.Errorf("unsafe route %s: gateway %q weight %d", r.Route, v.Gateway, v.Weight)
				}
			}
		}
	}
	return nil
}

func checkRule(r policy.FirewallRule) error {
	switch r.Proto {
	case "any", "tcp", "udp", "icmp":
	default:
		return fmt.Errorf("proto %q", r.Proto)
	}
	if r.Port != "" && !portRe.MatchString(r.Port) {
		return fmt.Errorf("port %q", r.Port)
	}
	if (r.Host == "") == (r.Group == "") {
		return errors.New("not exactly one of host and group")
	}
	if strings.ContainsAny(r.Host+r.Group, " \t\n") {
		return errors.New("a space in the host or the group")
	}
	if r.LocalCIDR != "" {
		if _, err := netip.ParsePrefix(r.LocalCIDR); err != nil {
			return fmt.Errorf("local_cidr %q", r.LocalCIDR)
		}
	}
	return nil
}
