// Package hostnet is the host configuration of Magrathea for the diagnosis (question 535; plan 11, section 3,
// "Diagnosis data"): the routes, the excluded routes and the DNS that Magrathea set, the connected networks and the
// DNS servers of the underlay, and the overlap check of question 534 (a route of Magrathea that overlaps a directly
// connected network of the underlay).
//
// The configuration is the one that the agent intended (the files of the current generation, or the VpnService
// settings of the Android core), not a read of the routing table of the system.
package hostnet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/zone"
	"go.yaml.in/yaml/v3"
)

// The kinds of a route of Magrathea.
const (
	KindOverlay = "overlay" // a network of the certificate (the interface of Nebula)
	KindUnsafe  = "unsafe"  // an unsafe route: a route of a subnet gateway, or an additional route
	KindExit    = "exit"    // the default route of the full tunnel through an exit node
)

// The paths of the addresses of an overlap.
const (
	PathUnderlay = "underlay" // the local network keeps the addresses
	PathTunnel   = "tunnel"   // the route of Magrathea takes them
	PathUnclear  = "unclear"  // the system decides (an equal route without a metric)
)

// MaxWarnings is the largest number of overlap warnings in the posture report.
const MaxWarnings = 16

// Route is a route of Magrathea.
type Route struct {
	Network string `json:"network"`
	Kind    string `json:"kind"`
	Via     string `json:"via,omitempty"`
	// Installed: the route is in the routing table of the system. Not installed: the route of an exit node (magrathea
	// nebula makes its own table for it).
	Installed bool `json:"installed"`
	// Forced: the route has no low priority (the client setting routes.forced): it wins over an equal local network.
	Forced bool `json:"forced,omitempty"`
}

// DNS is the DNS of the overlay that Magrathea set.
type DNS struct {
	Mode    string   `json:"mode"`
	Zone    string   `json:"zone,omitempty"`
	Servers []string `json:"servers,omitempty"` // the DNS servers of the zone on this host (the stub or the core)
	Forward []string `json:"forward,omitempty"` // the mode full: the DNS servers of the admin for the other names
	Search  []string `json:"search,omitempty"`
}

// Config is the configuration of Magrathea on the host.
type Config struct {
	Interface string   `json:"interface,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Routes    []Route  `json:"routes,omitempty"`
	Excluded  []string `json:"excluded,omitempty"`  // the networks that do not go through the exit node
	Exit      string   `json:"exit,omitempty"`      // the exit node of the full tunnel
	FallBack  string   `json:"fall_back,omitempty"` // the exit node without a tunnel: the traffic goes directly (Android)
	DNS       *DNS     `json:"dns,omitempty"`
}

// UnderlayDNS is a DNS server of the underlay and its path.
type UnderlayDNS struct {
	Server string `json:"server"`
	Tunnel bool   `json:"tunnel"` // the routes of Magrathea send the queries to it into the tunnel
}

// Underlay is the network of the host without Magrathea.
type Underlay struct {
	Networks []string      `json:"networks"`
	DNS      []UnderlayDNS `json:"dns"`
	Errors   []string      `json:"errors,omitempty"` // what the agent could not read
}

// Overlap is a route of Magrathea that overlaps a connected network of the underlay.
type Overlap struct {
	Route   string `json:"route"`
	Network string `json:"network"`
	Path    string `json:"path"` // the path of the addresses of the smaller of the two
}

// Report is the host configuration in the scope network of the debug mode.
type Report struct {
	Magrathea *Config   `json:"magrathea,omitempty"`
	Underlay  Underlay  `json:"underlay"`
	Overlaps  []Overlap `json:"overlaps,omitempty"`
	// Resolver: the counters of the DNS of the Android core for each path (zone, underlay, tunnel).
	Resolver any    `json:"resolver,omitempty"`
	Error    string `json:"error,omitempty"` // the configuration could not be read
}

// Warning is an overlap in the posture report: only the route of Magrathea and the path. The connected network is an
// address of the place of the device: only the scope network of the debug mode has it.
type Warning struct {
	Route string
	Path  string
}

// Parse reads the configuration of Magrathea from the files of a generation: the overlay networks (the certificate),
// nebula.yml, routing.json (nil: none) and dns.json (nil: none).
func Parse(networks []netip.Prefix, nebulaYML, routingJSON, dnsJSON []byte) (*Config, error) {
	c := &Config{}
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, n := range networks {
		c.Addresses = append(c.Addresses, n.String())
		c.Routes = append(c.Routes, Route{Network: n.Masked().String(), Kind: KindOverlay, Installed: true})
	}
	var cfg struct {
		Tun struct {
			Dev          string `yaml:"dev"`
			UnsafeRoutes []struct {
				Route   string `yaml:"route"`
				Via     any    `yaml:"via"`
				Install *bool  `yaml:"install"`
				Metric  int    `yaml:"metric"`
			} `yaml:"unsafe_routes"`
		} `yaml:"tun"`
	}
	if err := yaml.Unmarshal(nebulaYML, &cfg); err != nil {
		return nil, fmt.Errorf("hostnet: nebula.yml: %w", err)
	}
	c.Interface = cfg.Tun.Dev
	for _, r := range cfg.Tun.UnsafeRoutes {
		p, err := netip.ParsePrefix(r.Route)
		if err != nil {
			continue
		}
		rt := Route{Network: p.Masked().String(), Kind: KindUnsafe, Installed: r.Install == nil || *r.Install}
		if s, ok := r.Via.(string); ok {
			rt.Via = s
		}
		if p.Bits() == 0 && !rt.Installed {
			rt.Kind = KindExit
		}
		rt.Forced = rt.Installed && r.Metric == 0
		c.Routes = append(c.Routes, rt)
	}
	if len(bytes.TrimSpace(routingJSON)) > 0 {
		f := &gateway.File{}
		if err := json.Unmarshal(routingJSON, f); err != nil {
			return nil, fmt.Errorf("hostnet: %s: %w", gateway.FileName, err)
		}
		if ft := f.FullTunnel; ft != nil {
			c.Exit = ft.Exit
			for _, e := range ft.Excluded {
				add(&c.Excluded, e)
			}
			if !ft.BlockLocalNetwork {
				for _, e := range gateway.LocalNetworks() {
					add(&c.Excluded, e)
				}
			}
		}
	}
	if len(bytes.TrimSpace(dnsJSON)) > 0 {
		f, err := zone.Parse(dnsJSON)
		if err != nil {
			return nil, err
		}
		if f.Active() {
			c.DNS = &DNS{Mode: f.Mode, Zone: f.Zone, Servers: slices.Clone(f.Addresses), Search: slices.Clone(f.Search)}
			if f.Mode == zone.ModeFull {
				c.DNS.Forward = slices.Clone(f.Servers)
			}
		}
	}
	return c, nil
}

// Rules are the rules of the routing of a platform.
type Rules int

const (
	// RulesLinux: the longer prefix wins; the unsafe routes have a high metric, so an equal local network wins too,
	// unless the route is forced (Linux and Windows).
	RulesLinux Rules = iota
	// RulesOther: the longer prefix wins; the routes have no metric, so an equal network is not clear (the BSDs and
	// macOS).
	RulesOther
	// RulesAndroid: the routes of the VpnService win over each connected network; only the excluded routes stay on
	// the underlay.
	RulesAndroid
)

// RulesFor returns the rules of the operating system (runtime.GOOS).
func RulesFor(goos string) Rules {
	switch goos {
	case "linux", "windows":
		return RulesLinux
	case "android":
		return RulesAndroid
	}
	return RulesOther
}

// Table is the routing of the host: the configuration of Magrathea and the connected networks of the underlay.
type Table struct {
	Config    *Config
	Connected []netip.Prefix
	Rules     Rules
}

// routes returns the routes of Magrathea that send traffic into the tunnel.
func (t Table) routes() []Route {
	var out []Route
	for _, r := range t.Config.Routes {
		if r.Installed || (r.Kind == KindExit && t.Config.Exit != "") {
			out = append(out, r)
		}
	}
	return out
}

// InTunnel reports whether the host sends the address into the tunnel: the longest prefix of the routes of
// Magrathea, the excluded routes and (not on Android) the connected networks decides.
func (t Table) InTunnel(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	best, in := -1, false
	var winner Route
	for _, r := range t.routes() {
		p, err := netip.ParsePrefix(r.Network)
		if err == nil && p.Contains(a) && p.Bits() > best {
			best, in, winner = p.Bits(), true, r
		}
	}
	for _, e := range t.Config.Excluded {
		p, err := netip.ParsePrefix(e)
		if err == nil && p.Contains(a) && p.Bits() >= best {
			best, in = p.Bits(), false
		}
	}
	if t.Rules == RulesAndroid {
		return in
	}
	for _, c := range t.Connected {
		if !c.Contains(a) {
			continue
		}
		switch {
		case c.Bits() > best:
			best, in = c.Bits(), false
		case c.Bits() == best && in && t.equal(winner) != PathTunnel:
			in = false
		}
	}
	return in
}

// equal is the path of the addresses of a route that is equal to a connected network.
func (t Table) equal(r Route) string {
	switch {
	case t.Rules == RulesAndroid:
		return PathTunnel
	case r.Kind == KindOverlay:
		return PathUnclear
	case t.Rules == RulesLinux && r.Forced:
		return PathTunnel
	case t.Rules == RulesLinux:
		return PathUnderlay
	}
	return PathUnclear
}

// Overlaps returns each installed route of Magrathea (not the exit node) that overlaps a connected network, with the
// path of the addresses of the smaller of the two.
func (t Table) Overlaps() []Overlap {
	var out []Overlap
	for _, r := range t.routes() {
		if r.Kind == KindExit {
			continue
		}
		rp, err := netip.ParsePrefix(r.Network)
		if err != nil {
			continue
		}
		for _, c := range t.Connected {
			if !rp.Overlaps(c) {
				continue
			}
			o := Overlap{Route: r.Network, Network: c.String()}
			switch {
			case c.Bits() < rp.Bits():
				o.Path = PathTunnel
			case c.Bits() == rp.Bits():
				o.Path = t.equal(r)
			case t.Rules == RulesAndroid && t.InTunnel(c.Addr()):
				o.Path = PathTunnel
			default:
				o.Path = PathUnderlay
			}
			out = append(out, o)
		}
	}
	return out
}

// UnderlayDNS returns the DNS servers of the underlay (addresses; others are left out) with their path.
func (t Table) UnderlayDNS(servers []string) []UnderlayDNS {
	var out []UnderlayDNS
	for _, s := range servers {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		out = append(out, UnderlayDNS{Server: a.String(), Tunnel: t.InTunnel(a)})
	}
	return out
}

// Warnings returns the overlaps for the posture report: the route and the path, each pair once, at most MaxWarnings.
func Warnings(overlaps []Overlap) []Warning {
	var out []Warning
	for _, o := range overlaps {
		w := Warning{Route: o.Route, Path: o.Path}
		if !slices.Contains(out, w) && len(out) < MaxWarnings {
			out = append(out, w)
		}
	}
	return out
}

// connectedFrom returns the connected networks of the addresses of the interfaces: masked, each once, without
// loopback, link-local addresses and the own overlay addresses (the interface of Nebula).
func connectedFrom(addrs, overlay []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		ip := a.Addr()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || !ip.IsValid() {
			continue
		}
		if slices.ContainsFunc(overlay, func(o netip.Prefix) bool { return o.Addr() == ip.WithZone("") }) {
			continue
		}
		if p := netip.PrefixFrom(ip.WithZone("").Unmap(), a.Bits()).Masked(); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// parseResolvConf returns the name servers of a resolv.conf.
func parseResolvConf(b []byte) []string {
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			if _, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, f[1])
			}
		}
	}
	return out
}

// KnownOverlaps returns the overlaps of a posture report that a server node keeps: a network in its canonical form
// and a known path, without the local network, at most MaxWarnings (the device reports them; S-383: no free text).
func KnownOverlaps(list []*apiv1.RouteOverlap) []*apiv1.RouteOverlap {
	var out []*apiv1.RouteOverlap
	for _, o := range list {
		p, err := netip.ParsePrefix(o.GetRoute())
		if err != nil || p.Masked().String() != o.GetRoute() {
			continue
		}
		if !slices.Contains([]string{PathUnderlay, PathTunnel, PathUnclear}, o.GetPath()) || len(out) >= MaxWarnings {
			continue
		}
		out = append(out, &apiv1.RouteOverlap{Route: o.GetRoute(), Path: o.GetPath()})
	}
	return out
}
