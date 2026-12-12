// Package edge is `magrathea edge` (release 0.22, plan 32 §4, ADR-0054): the optional public component of an
// organization. It serves the public pages of the networks from the bundles that the nodes publish, and it holds the
// requests of the IdP and of the clients until a node of the network takes them (the pull relay). It keeps no secret
// of a network, makes no decision, and writes nothing to disk.
package edge

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config is the configuration file of the edge.
type Config struct {
	// Listen is the address of the public endpoints (default :443 with TLS, :80 in the mode proxy).
	Listen string `yaml:"listen"`
	// RelayListen is a separate listener of the relay API (/edge/v1/…; plan 32 §4.3); empty: the public listener.
	RelayListen string        `yaml:"relay_listen"`
	Hosts       []HostConfig  `yaml:"hosts"`
	Networks    []Attachment  `yaml:"networks"`
	Proxy       ProxyConfig   `yaml:"proxy"`
	Paths       PathConfig    `yaml:"paths"`
	Limits      LimitConfig   `yaml:"limits"`
	TLS         TLSModeConfig `yaml:"tls"`
	Peers       PeerConfig    `yaml:"peers"` // more replicas (ADR-0064); empty: one replica
}

// TLSModeConfig is the TLS mode of the edge (plan 32 §8.1): files, proxy or acme.
type TLSModeConfig struct {
	Mode string     `yaml:"mode"`
	ACME ACMEConfig `yaml:"acme"`
}

// LetsEncrypt is the default directory of the mode acme.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// ACMEConfig is the mode acme (plan 32 §8.1, §12.5): the certificates of the configured hosts from an ACME CA, with
// the challenges TLS-ALPN-01 (the public listener) and HTTP-01 (http_listen).
type ACMEConfig struct {
	Directory   string `yaml:"directory"`    // default Let's Encrypt
	Email       string `yaml:"email"`        // optional: the contact of the account
	AcceptTerms bool   `yaml:"accept_terms"` // necessary: the admin accepts the terms of the CA
	StateDir    string `yaml:"state_dir"`    // necessary: the account key and the certificates
	HTTPListen  string `yaml:"http_listen"`  // HTTP-01 and the redirect to HTTPS; default :80, "off": none
}

// HostConfig is a host name of the edge.
type HostConfig struct {
	Name     string `yaml:"name"`
	CertFile string `yaml:"cert_file"` // the mode files
	KeyFile  string `yaml:"key_file"`
	Prefix   string `yaml:"prefix"` // a path prefix of all endpoints except the two fixed .well-known paths
}

// Attachment is a network on a host (plan 32 §4.4).
type Attachment struct {
	Host        string `yaml:"host"`
	Network     string `yaml:"network"`
	Fingerprint string `yaml:"fingerprint"` // hex, the SHA-256 of manifest version 1
	Listed      bool   `yaml:"listed"`      // in the discovery document of the host (question 200)
	fp          []byte
}

// ProxyConfig: the addresses of a proxy whose forwarded header the edge trusts (plan 32 §8.1).
type ProxyConfig struct {
	Trusted []string `yaml:"trusted"`
	nets    []netip.Prefix
}

// PathConfig are the paths of the relay endpoints, with {network} (plan 32 §4.1).
type PathConfig struct {
	OidcCallback      string `yaml:"oidc_callback"`
	BackchannelLogout string `yaml:"backchannel_logout"`
	// The path access (release 0.22) is removed in release 0.23.1 (S-14): the node had no handler for it.
	// Scim is the base of the SCIM 2.0 endpoints (release 0.23): the edge relays each path below it.
	Scim string `yaml:"scim"`
}

// LimitConfig are the limits of each network (plan 32 §12.1).
type LimitConfig struct {
	Waiting    int           `yaml:"waiting"`     // waiting requests, default 100
	Body       int           `yaml:"body"`        // bytes, default 64 KiB
	Rate       float64       `yaml:"rate"`        // requests each second for each client address, default 20
	Burst      int           `yaml:"burst"`       // default 40
	AnswerWait time.Duration `yaml:"answer_wait"` // the longest wait for a node, default 30 s
}

var (
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	networkRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// LoadConfig reads and checks the configuration file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("edge: %s: %w", path, err)
	}
	return c, nil
}

// ParseConfig parses and checks a configuration.
func ParseConfig(b []byte) (*Config, error) {
	c := &Config{}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, err
	}
	return c, c.check()
}

func (c *Config) check() error {
	switch c.TLS.Mode {
	case "", "files":
		c.TLS.Mode = "files"
	case "proxy":
	case "acme":
		a := &c.TLS.ACME
		if !a.AcceptTerms || a.StateDir == "" {
			return fmt.Errorf("edge: tls.mode acme: tls.acme.accept_terms true (the terms of the CA) and tls.acme.state_dir")
		}
		if a.Directory == "" {
			a.Directory = LetsEncrypt
		}
		if !strings.HasPrefix(a.Directory, "https://") {
			return fmt.Errorf("edge: tls.acme.directory %q: an https URL", a.Directory)
		}
		if a.HTTPListen == "" {
			a.HTTPListen = ":80"
		}
	default:
		return fmt.Errorf("edge: tls.mode %q: files, proxy or acme", c.TLS.Mode)
	}
	if c.Listen == "" {
		c.Listen = ":443"
		if c.TLS.Mode == "proxy" {
			c.Listen = ":80"
		}
	}
	if len(c.Hosts) == 0 {
		return fmt.Errorf("edge: no hosts")
	}
	hosts := map[string]bool{}
	for _, h := range c.Hosts {
		if !hostRE.MatchString(h.Name) || hosts[h.Name] {
			return fmt.Errorf("edge: host %q: not a host name, or two times", h.Name)
		}
		if c.TLS.Mode == "files" && (h.CertFile == "" || h.KeyFile == "") {
			return fmt.Errorf("edge: host %s: cert_file and key_file (tls.mode files)", h.Name)
		}
		if h.Prefix != "" && (!strings.HasPrefix(h.Prefix, "/") || strings.HasSuffix(h.Prefix, "/")) {
			return fmt.Errorf("edge: host %s: the prefix starts with / and does not end with /", h.Name)
		}
		hosts[h.Name] = true
	}
	seen := map[string]bool{}
	for i := range c.Networks {
		a := &c.Networks[i]
		if !hosts[a.Host] {
			return fmt.Errorf("edge: network %s: no host %q", a.Network, a.Host)
		}
		if !networkRE.MatchString(a.Network) || seen[a.Host+"/"+a.Network] {
			return fmt.Errorf("edge: network %q on %s: not a DNS label, or two times", a.Network, a.Host)
		}
		fp, err := hex.DecodeString(strings.NewReplacer(":", "", " ", "").Replace(a.Fingerprint))
		if err != nil || len(fp) != 32 {
			return fmt.Errorf("edge: network %s: the fingerprint is not 32 bytes in hex", a.Network)
		}
		a.fp = fp
		seen[a.Host+"/"+a.Network] = true
	}
	for _, t := range c.Proxy.Trusted {
		p, err := netip.ParsePrefix(t)
		if err != nil {
			a, aerr := netip.ParseAddr(t)
			if aerr != nil {
				return fmt.Errorf("edge: proxy.trusted %q: an address or a network", t)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.Proxy.nets = append(c.Proxy.nets, p)
	}
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&c.Paths.OidcCallback, "/n/{network}/oidc/callback")
	def(&c.Paths.BackchannelLogout, "/n/{network}/oidc/backchannel-logout")
	def(&c.Paths.Scim, "/n/{network}/scim/v2")
	for _, p := range []string{c.Paths.OidcCallback, c.Paths.BackchannelLogout, c.Paths.Scim} {
		if !strings.HasPrefix(p, "/") || strings.Count(p, "{network}") != 1 {
			return fmt.Errorf("edge: the path %q: it starts with / and has {network} one time", p)
		}
	}
	if c.Limits.Waiting <= 0 {
		c.Limits.Waiting = 100
	}
	if c.Limits.Body <= 0 {
		c.Limits.Body = 64 << 10
	}
	if c.Limits.Body > MaxBody { // S-267: one relayed request must fit into a poll answer that a node reads
		return fmt.Errorf("edge: limits.body %d: at most %d bytes", c.Limits.Body, MaxBody)
	}
	if c.Limits.Rate <= 0 {
		c.Limits.Rate = 20
	}
	if c.Limits.Burst <= 0 {
		c.Limits.Burst = 40
	}
	if c.Limits.AnswerWait <= 0 {
		c.Limits.AnswerWait = 30 * time.Second
	}
	return nil
}
