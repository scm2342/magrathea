// Package nebulacfg is the Nebula configuration that a server node makes for a host (plans/18), as a type. The
// server writes it; the agent reads it with an allowlist of the keys (ADR-0043, F28 of plan 30): an unknown key
// is refused, and the values are checked. The agent then writes only these settings (and its local ones) into
// nebula.yml, so that a node can not turn on other Nebula functions (for example sshd or a relay).
package nebulacfg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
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
	Tun      *policy.Tun     `yaml:"tun,omitempty"`   // the routes that the host can use (plans/24)
	Relay    *Relay          `yaml:"relay,omitempty"` // ADR-0051; nil: no relays in the network
	Firewall policy.Firewall `yaml:"firewall"`
}

// Relay is the relay section of Nebula (ADR-0051): a server node that the admin selects is a relay (AmRelay); a
// device uses these nodes (Relays: their overlay addresses, also the relays through which others reach it).
type Relay struct {
	Relays    []string `yaml:"relays,omitempty"`
	AmRelay   bool     `yaml:"am_relay,omitempty"`
	UseRelays bool     `yaml:"use_relays"`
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
	// S-334 (SR-2026-12-15): the compiler never makes an inbound wildcard (F19: Nebula reads the group any and the
	// host any as each host, also a bootstrap certificate); a node that sends one opens the device.
	for _, r := range c.Firewall.Inbound {
		if r.Host == "any" || r.Group == "any" {
			return fmt.Errorf("firewall rule %s: an inbound wildcard", r)
		}
	}
	for _, rules := range [][]policy.FirewallRule{c.Firewall.Inbound, c.Firewall.Outbound} {
		for _, r := range rules {
			if err := checkRule(r); err != nil {
				return fmt.Errorf("firewall rule %s: %w", r, err)
			}
		}
	}
	if r := c.Relay; r != nil {
		// A device is no relay, and it uses only server nodes (its lighthouses) as relays: a node can not send
		// the traffic of a device through another host (ADR-0051).
		if r.AmRelay {
			return errors.New("a device is not a relay")
		}
		seen := map[string]bool{}
		for _, ip := range r.Relays {
			if _, err := netip.ParseAddr(ip); err != nil {
				return fmt.Errorf("relay %q is not an address", ip)
			}
			if !slices.Contains(c.Lighthouse.Hosts, ip) {
				return fmt.Errorf("relay %s is not a server node of the network", ip)
			}
			if seen[ip] {
				return fmt.Errorf("relay %s twice", ip)
			}
			seen[ip] = true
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
			if r.MTU != 0 && (r.MTU < 1280 || r.MTU > 9000) { // the routes to the WireGuard pools (plan 58 §3)
				return fmt.Errorf("unsafe route %s: mtu %d", r.Route, r.MTU)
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
	n := 0
	for _, s := range []string{r.Host, r.Group, r.CIDR} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return errors.New("not exactly one of host, group and cidr")
	}
	if strings.ContainsAny(r.Host+r.Group, " \t\n") {
		return errors.New("a space in the host or the group")
	}
	if r.CIDR != "" { // the address of a WireGuard peer, or a network of a route on a bridge identity (plan 58 §3)
		if _, err := netip.ParsePrefix(r.CIDR); err != nil {
			return fmt.Errorf("cidr %q", r.CIDR)
		}
	}
	if r.LocalCIDR != "" && r.LocalCIDR != "any" { // any: each network of a gateway (plans/24)
		if _, err := netip.ParsePrefix(r.LocalCIDR); err != nil {
			return fmt.Errorf("local_cidr %q", r.LocalCIDR)
		}
	}
	return nil
}

// AgreementHash is the hash of a bundle that two nodes must agree on (ADR-0043, question 148): the bundle without
// its version and hash, without the CA bundle (the agent takes it from the manifest) and without the blocklist
// (also in the Nebula configuration): each node adds its local entries (a revocation without quorum, the issue
// log of the unmanaged devices), and the agent applies the union of both blocklists.
func AgreementHash(b *apiv1.ConfigBundle) ([]byte, error) {
	cfg, err := Parse(b.GetNebulaConfig())
	if err != nil {
		return nil, err
	}
	cfg.PKI.Blocklist = nil
	yml, err := cfg.Marshal()
	if err != nil {
		return nil, err
	}
	c := proto.Clone(b).(*apiv1.ConfigBundle)
	c.ConfigVersion, c.ConfigHash, c.CaBundle, c.Blocklist, c.NebulaConfig = 0, nil, nil, nil, yml
	for _, w := range c.WireguardBridges { // S-409: the blocklist of a bridge identity is local too
		w.RevokedKeys = nil // S-412: the peers that a node revoked locally
		if w.NebulaConfig, err = withBlocklist(w.GetNebulaConfig(), nil); err != nil {
			return nil, fmt.Errorf("bridge %s: %w", w.GetName(), err)
		}
	}
	for _, v := range c.Services { // S-472: the blocklist of a service identity is local too
		if v.NebulaConfig, err = withBlocklist(v.GetNebulaConfig(), nil); err != nil {
			return nil, fmt.Errorf("service %s: %w", v.GetName(), err)
		}
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// MergeBlocklists returns b with the union of the blocklists of b and other (sorted), in the bundle and in each
// Nebula configuration of the bundle (the host, the bridge identities, the service identities).
func MergeBlocklists(b, other *apiv1.ConfigBundle) (*apiv1.ConfigBundle, error) {
	cfg, err := Parse(b.GetNebulaConfig())
	if err != nil {
		return nil, err
	}
	ocfg, err := Parse(other.GetNebulaConfig())
	if err != nil {
		return nil, err
	}
	hexes := map[string]bool{}
	for _, fp := range append(cfg.PKI.Blocklist, ocfg.PKI.Blocklist...) {
		hexes[fp] = true
	}
	raws := map[string][]byte{}
	for _, fp := range append(slices.Clone(b.GetBlocklist()), other.GetBlocklist()...) {
		raws[string(fp)] = fp
	}
	out := proto.Clone(b).(*apiv1.ConfigBundle)
	cfg.PKI.Blocklist = slices.Sorted(maps.Keys(hexes))
	if out.NebulaConfig, err = cfg.Marshal(); err != nil {
		return nil, err
	}
	out.Blocklist = nil
	for _, k := range slices.Sorted(maps.Keys(raws)) {
		out.Blocklist = append(out.Blocklist, raws[k])
	}
	// S-409: each bridge identity gets the union of the blocklists of its configurations on both nodes. The two
	// bundles agree (AgreementHash), so they have the same bridges; a bridge without a pair keeps its own list.
	for _, w := range out.WireguardBridges {
		own, err := Parse(w.GetNebulaConfig())
		if err != nil {
			return nil, fmt.Errorf("bridge %s: %w", w.GetName(), err)
		}
		set, revoked := map[string]bool{}, map[string]bool{}
		for _, fp := range own.PKI.Blocklist {
			set[fp] = true
		}
		for _, k := range w.GetRevokedKeys() {
			revoked[k] = true
		}
		for _, o := range other.GetWireguardBridges() {
			if o.GetName() != w.GetName() {
				continue
			}
			for _, k := range o.GetRevokedKeys() {
				revoked[k] = true
			}
			ocfg, err := Parse(o.GetNebulaConfig())
			if err != nil {
				return nil, fmt.Errorf("bridge %s: %w", w.GetName(), err)
			}
			for _, fp := range ocfg.PKI.Blocklist {
				set[fp] = true
			}
		}
		w.RevokedKeys = nil
		if len(revoked) > 0 {
			w.RevokedKeys = slices.Sorted(maps.Keys(revoked))
		}
		if w.NebulaConfig, err = withBlocklist(w.GetNebulaConfig(), slices.Sorted(maps.Keys(set))); err != nil {
			return nil, fmt.Errorf("bridge %s: %w", w.GetName(), err)
		}
	}
	// S-472: each service identity gets the union too, paired by the ID of the identity.
	for _, v := range out.Services {
		var others [][]byte
		for _, o := range other.GetServices() {
			if o.GetIdentityId() == v.GetIdentityId() {
				others = append(others, o.GetNebulaConfig())
			}
		}
		if v.NebulaConfig, err = unionBlocklist(v.GetNebulaConfig(), others); err != nil {
			return nil, fmt.Errorf("service %s: %w", v.GetName(), err)
		}
	}
	return out, nil
}

// unionBlocklist returns the Nebula configuration own with the union of its blocklist and the blocklists of the
// configurations others (sorted).
func unionBlocklist(own []byte, others [][]byte) ([]byte, error) {
	cfg, err := Parse(own)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, fp := range cfg.PKI.Blocklist {
		set[fp] = true
	}
	for _, o := range others {
		ocfg, err := Parse(o)
		if err != nil {
			return nil, err
		}
		for _, fp := range ocfg.PKI.Blocklist {
			set[fp] = true
		}
	}
	return withBlocklist(own, slices.Sorted(maps.Keys(set)))
}

// withBlocklist returns the Nebula configuration yml with the blocklist list.
func withBlocklist(yml []byte, list []string) ([]byte, error) {
	cfg, err := Parse(yml)
	if err != nil {
		return nil, err
	}
	cfg.PKI.Blocklist = list
	return cfg.Marshal()
}
