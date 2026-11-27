package mobile

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
	"go.yaml.in/yaml/v3"
)

// vpnSettings is the configuration of the VpnService (VPNConfig, JSON): the app gives it to VpnService.Builder.
type vpnSettings struct {
	Addresses []string `json:"addresses"`          // addAddress: the overlay addresses with the prefix length
	Routes    []string `json:"routes"`             // addRoute: the overlay networks, the unsafe routes, the full tunnel
	Excluded  []string `json:"excluded,omitempty"` // excludeRoute (API 33): routes.excluded and the local networks
	DNS       []string `json:"dns,omitempty"`      // addDnsServer: the overlay addresses of the server nodes
	Search    []string `json:"search,omitempty"`   // addSearchDomain
	MTU       int      `json:"mtu"`
	// Exit is the exit node of the full tunnel, or empty. KillSwitch: the app tells the user to turn on "block
	// connections without VPN" of Android (the app can not turn it on itself).
	Exit       string `json:"exit,omitempty"`
	KillSwitch bool   `json:"kill_switch,omitempty"`
}

// defaultMTU is the MTU of Nebula without tun.mtu.
const defaultMTU = 1300

// vpnConfig reads the VPN configuration from the current generation of the agent directory.
func vpnConfig(dir string) (*vpnSettings, error) {
	cur := filepath.Join(dir, "current")
	hostPEM, err := os.ReadFile(filepath.Join(cur, "host.crt"))
	if err != nil {
		return nil, err
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(hostPEM)
	if err != nil {
		return nil, fmt.Errorf("host.crt: %w", err)
	}
	v := &vpnSettings{MTU: defaultMTU}
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, n := range c.Networks() {
		add(&v.Addresses, n.String())
		add(&v.Routes, n.Masked().String())
	}
	raw, err := os.ReadFile(filepath.Join(cur, "nebula.yml"))
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Tun struct {
			MTU          int `yaml:"mtu"`
			UnsafeRoutes []struct {
				Route string `yaml:"route"`
			} `yaml:"unsafe_routes"`
		} `yaml:"tun"`
		Lighthouse struct {
			Hosts []string `yaml:"hosts"`
		} `yaml:"lighthouse"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("nebula.yml: %w", err)
	}
	if cfg.Tun.MTU > 0 {
		v.MTU = cfg.Tun.MTU
	}
	for _, r := range cfg.Tun.UnsafeRoutes {
		if p, err := netip.ParsePrefix(r.Route); err == nil {
			add(&v.Routes, p.Masked().String())
		}
	}
	if b, err := os.ReadFile(filepath.Join(cur, gateway.FileName)); err == nil {
		if f, err := gateway.Parse(b); err == nil && f.FullTunnel != nil {
			ft := f.FullTunnel
			v.Exit, v.KillSwitch = ft.Exit, ft.KillSwitch
			for _, e := range ft.Excluded {
				add(&v.Excluded, e)
			}
			if !ft.BlockLocalNetwork {
				for _, e := range gateway.LocalNetworks() {
					add(&v.Excluded, e)
				}
			}
		}
	}
	if f := dnsFile(dir); f.Active() {
		v.DNS = dnsAddrs(cfg.Lighthouse.Hosts)
		v.Search = slices.Clone(f.Search)
	}
	return v, nil
}

// dnsAddrs are the addresses for the DNS of the VpnService: the overlay addresses of the lighthouses (the server
// nodes); the core answers the queries to them (dns.go).
func dnsAddrs(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			out = append(out, a.String())
		}
	}
	return out
}

// dnsFile reads dns.json of the current generation; nil without one.
func dnsFile(dir string) *zone.File {
	b, err := os.ReadFile(filepath.Join(dir, "current", zone.FileName))
	if err != nil {
		return nil
	}
	f, err := zone.Parse(b)
	if err != nil {
		return nil
	}
	return f
}

func (v *vpnSettings) json() string {
	b, _ := json.Marshal(v)
	return string(b)
}

// inTunnel reports whether the VPN sends the address into the TUN: the longest prefix of the routes and of the
// excluded routes decides (as Android does with addRoute and excludeRoute).
func (v *vpnSettings) inTunnel(a netip.Addr) bool {
	best, in := -1, false
	for _, list := range []struct {
		cidrs []string
		in    bool
	}{{v.Routes, true}, {v.Excluded, false}} {
		for _, c := range list.cidrs {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Contains(a) {
				continue
			}
			// The longer prefix wins; with the same length, the excluded route.
			if p.Bits() > best || (p.Bits() == best && !list.in) {
				best, in = p.Bits(), list.in
			}
		}
	}
	return in
}
