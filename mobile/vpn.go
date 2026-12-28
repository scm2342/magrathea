package mobile

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/hostnet"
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
	// FallBack is the exit node without a tunnel: the traffic goes directly (plan 72); Exit is then empty.
	FallBack string `json:"fall_back,omitempty"`

	unsafe []netip.Prefix // the unsafe routes of nebula.yml (a part of Routes)
	forced []netip.Prefix // the unsafe routes of the client setting routes.forced (a part of unsafe; S-473)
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
				Route   string `yaml:"route"`
				Metric  int    `yaml:"metric"`
				Install *bool  `yaml:"install"`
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
			v.unsafe = append(v.unsafe, p.Masked())
			// S-473: the agent writes the metric of the unsafe routes for each installed route that is not in the
			// client setting routes.forced (generation.Complete; the same rule as hostnet).
			if r.Metric == 0 && (r.Install == nil || *r.Install) {
				v.forced = append(v.forced, p.Masked())
			}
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

// fallBack makes the VPN of "No exit node" (plan 72): no default routes and no excluded networks of the full tunnel.
func (v *vpnSettings) fallBack() {
	v.FallBack, v.Exit = v.Exit, ""
	isDefault := func(p netip.Prefix) bool { return p.Bits() == 0 }
	v.Routes = slices.DeleteFunc(v.Routes, func(s string) bool {
		p, err := netip.ParsePrefix(s)
		return err == nil && isDefault(p)
	})
	v.unsafe, v.forced = slices.DeleteFunc(v.unsafe, isDefault), slices.DeleteFunc(v.forced, isDefault)
	v.Excluded = nil
}

// dnsFile is dnsFile for this VPN: in the fallback, the mode full of the exit node (exit.dns) is the mode split.
func (v *vpnSettings) dnsFile(dir string) *zone.File {
	f := dnsFile(dir)
	if f != nil && f.ExitFull && v.FallBack != "" {
		f.Mode, f.Servers = zone.ModeSplit, nil
	}
	return f
}

// excludeConnected applies question 534: without a full tunnel, a connected network of the underlay that is more
// specific than an unsafe route stays on the underlay (the rule of Linux: the longer prefix wins). Thus the DNS
// server and the other hosts of the local network stay reachable. A network that is equal to the route or shorter
// stays in the tunnel (the admin wants the route), and the overlay networks always stay in the tunnel (they are
// the addresses of the network; a local network does not take them). A full tunnel does not change: its local
// networks are the setting BlockLocalNetwork.
//
// S-473 (SR-2026-12-22): a network inside a route of the client setting routes.forced stays in the tunnel. The local
// network (DHCP, router advertisements) selects the connected networks: without this, the operator of a Wi-Fi could
// take any part of a forced route out of the tunnel.
func (v *vpnSettings) excludeConnected(connected []netip.Prefix) {
	if v.Exit != "" {
		return
	}
	for _, c := range connected {
		if v.overlay(c) || slices.ContainsFunc(v.forced, func(f netip.Prefix) bool { return f.Overlaps(c) }) {
			continue
		}
		for _, r := range v.unsafe {
			if r.Bits() < c.Bits() && r.Contains(c.Addr()) {
				if s := c.String(); !slices.Contains(v.Excluded, s) {
					v.Excluded = append(v.Excluded, s)
				}
				break
			}
		}
	}
}

// overlay reports whether the network overlaps a route that is not an unsafe route (the overlay networks).
func (v *vpnSettings) overlay(c netip.Prefix) bool {
	for _, s := range v.Routes {
		r, err := netip.ParsePrefix(s)
		if err == nil && !slices.Contains(v.unsafe, r) && r.Overlaps(c) {
			return true
		}
	}
	return false
}

// parseConnected reads the connected networks that the app gives (comma-separated prefixes from the LinkProperties
// of the underlay). It masks them and ignores what it can not parse.
func parseConnected(list string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(list, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		if p = p.Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// ownAddress reports whether the list of the app (comma-separated prefixes, not masked) has an address of the own
// overlay addresses (the addresses of the VPN, with the prefix length).
func ownAddress(addresses []string, list string) bool {
	var own []netip.Addr
	for _, s := range addresses {
		if p, err := netip.ParsePrefix(s); err == nil {
			own = append(own, p.Addr())
		}
	}
	for _, s := range strings.Split(list, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil && slices.Contains(own, p.Addr()) {
			return true
		}
	}
	return false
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

// hostReport is the host configuration of the phone for the scope network of the debug mode (question 535): the
// settings of the VpnService, the connected networks and the DNS servers of the underlay (from the app), the overlaps
// and the counters of the resolver of the core.
func hostReport(v *vpnSettings, f *zone.File, connected []netip.Prefix, upstream []string, counters any) *hostnet.Report {
	c := &hostnet.Config{Addresses: slices.Clone(v.Addresses), Excluded: slices.Clone(v.Excluded), Exit: v.Exit,
		FallBack: v.FallBack}
	for _, s := range v.Routes {
		r := hostnet.Route{Network: s, Kind: hostnet.KindOverlay, Installed: true}
		if p, err := netip.ParsePrefix(s); err == nil && slices.Contains(v.unsafe, p) {
			r.Kind = hostnet.KindUnsafe
			if p.Bits() == 0 {
				r.Kind = hostnet.KindExit
			}
		}
		c.Routes = append(c.Routes, r)
	}
	if f.Active() {
		c.DNS = &hostnet.DNS{Mode: f.Mode, Zone: f.Zone, Servers: slices.Clone(v.DNS), Search: slices.Clone(v.Search)}
		if f.Mode == zone.ModeFull {
			c.DNS.Forward = slices.Clone(f.Servers)
		}
	}
	t := hostnet.Table{Config: c, Connected: connected, Rules: hostnet.RulesAndroid}
	r := &hostnet.Report{Magrathea: c, Overlaps: t.Overlaps(), Underlay: hostnet.Underlay{Networks: []string{},
		DNS: t.UnderlayDNS(upstream)}, Resolver: counters}
	for _, p := range connected {
		r.Underlay.Networks = append(r.Underlay.Networks, p.String())
	}
	return r
}

// hostNetwork is the agent option HostNetwork of the core.
func (c *Core) hostNetwork() *hostnet.Report {
	v, err := c.vpnSettings()
	if err != nil {
		return &hostnet.Report{Error: err.Error()}
	}
	c.vpnMu.Lock()
	connected := slices.Clone(c.connected)
	c.vpnMu.Unlock()
	return hostReport(v, v.dnsFile(c.dir), connected, c.res.upstreamServers(), c.res.diag.snapshot())
}
