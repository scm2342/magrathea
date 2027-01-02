package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// CompilerVersion is the version of the compiler output (plans/17).
const CompilerVersion = 1

// System groups (plans/15, plans/17). The values are the same as in internal/pki.
const (
	GroupMember    = "mg:member"
	GroupBootstrap = "mg:bootstrap"
	// GroupNewDevice is the only group of an auto-restricted device (release 0.17, plans/29): not mg:member, thus
	// any does not select it. It is the only mg: group that the policy can select (group:mg:new-device).
	GroupNewDevice = "mg:new-device"
	// GroupRestricted is the only group of a device that the gate of the documents restricted (release 0.35, plan 47
	// §4.4): it reaches only the server nodes. The policy can not select it.
	GroupRestricted = "mg:restricted"
	// GroupService is the system group of the device of a Kubernetes Service (release 0.47, plan 56 §11.1) in place of
	// mg:member: any as a source does not select it; any as a destination does. It reaches only the API port of the
	// server nodes.
	GroupService = "mg:service"
	// GroupDeviceService is the system group of the identity of a service of a device (release 0.51, plan 61 §3,
	// R-01): any does not select it, as a source and as a destination, and it has no rule of the invariants. Only a
	// group of the service or its device name reaches it.
	GroupDeviceService = "mg:device-service"
	userPrefix         = "u:"
)

// LargeEffect is the number of destination hosts above which a rule gets a warning (plans/17).
const LargeEffect = 50

// Names are the groups, users (logins) and devices that exist. Check uses them.
type Names struct {
	Groups, Users, Devices, Routes, Exits, Nodes, Bridges map[string]bool
}

// Check reports references to groups, users or devices that do not exist (plans/17: this finds typing errors).
// The FSM calls it when a change set sets the policy. Later deletions do not make the policy invalid: the
// compiler then matches nothing for the reference, and warns.
func (p *Policy) Check(n Names) error {
	var errs Errors
	for _, r := range p.Rules {
		for _, s := range slices.Concat(r.From, r.To) {
			var known bool
			switch s.Kind {
			case KindAny:
				known = true
			case KindGroup:
				known = n.Groups[s.Name]
			case KindUser:
				known = n.Users[s.Name]
			case KindDevice:
				known = n.Devices[s.Name]
			case KindNode:
				known = n.Nodes[s.Name]
			case KindRoute:
				known = n.Routes[s.Name]
			case KindExit:
				known = n.Exits[s.Name]
			case KindWireGuard:
				known = n.Bridges[s.Name]
			}
			if !known {
				errs = append(errs, Error{r.Line, fmt.Sprintf("%s does not exist", s)})
			}
		}
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

// Host is one host of the network for the compiler: a device or a server node.
type Host struct {
	ID       string   // device ID or node ID
	Device   string   // device name (DNS label); empty for a node
	Node     string   // node name (DNS label); empty for a device
	CertName string   // name of the operational certificate (plans/02: the FQDN)
	Groups   []string // groups of the operational certificate (with mg:member and u:<owner>)
	// Operational: the host has an operational certificate (an active device, or a node). Other hosts have only
	// the bootstrap certificate (group mg:bootstrap); the policy never selects them.
	Operational    bool
	Server         bool // a Magrathea server node: the invariants of the API port
	StrictOutbound bool // outbound rules only from the inbound rules of the peers (plans/02)
	// Workload: an instance of a workload class (plan 73 DR-13): no outbound rule. It only answers the connections
	// that it accepted (their conntrack entries); it reaches the server nodes through the underlay.
	Workload bool
	IP4, IP6 netip.Addr
	// UnsafeNetworks are the networks of the routes of this host as a gateway (plans/24): they are in its
	// operational certificate. Sorted.
	UnsafeNetworks []netip.Prefix
	// Bridge is the name of the WireGuard bridge of a bridge identity (plan 58, ADR-0090): its only group is
	// GroupWireGuardBridge and its unsafe networks are the pools. The policy never selects it.
	Bridge string
	// FirewallCIDR: the agent of the host reports the device feature firewall-cidr (plan 58 §3): only such a host gets
	// the rules and the routes of WireGuard peers.
	FirewallCIDR bool
	// DNSWildcard: the agent of the host reports the capability dns-wildcard (plan 59 §4): only such a host gets the
	// wildcard records in its zone view.
	DNSWildcard bool
	// Service is the ID of the service of a service identity (plan 61 §3): its groups are the groups of the service
	// and GroupDeviceService. Its host runs it; it is never a source of a rule.
	Service string
	// OwnUser and OwnPorts: the audience "own" of a service of a device of a user (plan 61 §7.2): the login of the
	// owner and the TCP ports of the service. The identity gets one inbound rule for each port from u:<login>, without
	// a policy line. Only on a service identity.
	OwnUser  string
	OwnPorts []uint32
	// Repairs are the destinations for the repair of a device that only gatekeepers restrict (plan 79 §4.8, ADR-0105
	// item 9): the host has only GroupRestricted, and each destination accepts its certificate name at the ports. The
	// policy does not select it; no other host gets a rule from it.
	Repairs []Repair
}

// Repair is one destination for the repair of a restricted host (plan 79 §4.8): the host ID of the destination (a
// device, or the device of a Kubernetes Service), the protocol and the ports (sorted, without duplicates).
type Repair struct {
	To    string
	Proto string // tcp or udp
	Ports []uint32
}

// Route is a route of the model (plans/24): site networks behind gateways.
type Route struct {
	Name     string
	CIDRs    []netip.Prefix // sorted
	Gateways []Gateway      // sorted by host ID
}

// Gateway is one gateway of a route.
type Gateway struct {
	HostID string
	Weight int
}

// Exit is an exit node of the model (plans/24).
type Exit struct {
	Name   string
	HostID string
}

// Model is the input of the compiler besides the policy.
type Model struct {
	Hosts   []Host
	Routes  []Route // sorted by name
	Exits   []Exit  // sorted by name
	APIPort uint16  // TCP port of the Magrathea API on the overlay IP of the server nodes
	// Restricted: the gate of auto-restricted is open (release 0.17): the server nodes accept mg:new-device at the
	// API port. Before the gate the output is the same as before.
	Restricted bool
	// Consent: the gate of the documents is open (release 0.35, plan 47 §4.4): the server nodes accept mg:restricted
	// at the API port.
	Consent bool
	// Fixes035: the gate check/fixes-0.35 is open: a device selector does not reach an auto-restricted device (S-114).
	Fixes035 bool
	// Services: the network has a Kubernetes cluster (release 0.47, plan 56): the server nodes accept mg:service at
	// the API port.
	Services bool
	Bridges  []Bridge // sorted by name (plan 58)
	Peers    []Peer   // the active WireGuard peers, sorted by ID
}

// FirewallRule is one Nebula firewall rule. Exactly one of Host, Group and CIDR is set. LocalCIDR is set on a
// gateway: the rule admits traffic to this network of a route, not to the gateway (plans/24); and on a bridge identity:
// the address of a WireGuard peer (plan 58). CIDR is the address of the remote side: of a WireGuard peer, or the network
// of a route on a bridge identity.
type FirewallRule struct {
	Port      string `yaml:"port,omitempty"` // empty for ICMP
	Proto     string `yaml:"proto"`
	Host      string `yaml:"host,omitempty"`
	Group     string `yaml:"group,omitempty"`
	CIDR      string `yaml:"cidr,omitempty"`
	LocalCIDR string `yaml:"local_cidr,omitempty"`
}

func (r FirewallRule) principal() string {
	switch {
	case r.Host != "":
		return "host:" + r.Host
	case r.Group != "":
		return "group:" + r.Group
	}
	return "cidr:" + r.CIDR
}

func (r FirewallRule) String() string {
	s := r.principal() + " " + portText(r.Proto, r.Port)
	if r.LocalCIDR != "" {
		s += " to " + r.LocalCIDR
	}
	return s
}

// portText is proto/port, or only the protocol for ICMP.
func portText(proto, port string) string {
	if port == "" {
		return proto
	}
	return proto + "/" + port
}

// Firewall is the Nebula firewall section.
type Firewall struct {
	Outbound []FirewallRule `yaml:"outbound"`
	Inbound  []FirewallRule `yaml:"inbound"`
}

// HostConfig is the compiler output for one host: the parts of the Nebula configuration that the policy and the
// invariants decide. The server adds the other parts (pki, static_host_map, lighthouse; plans/18).
type HostConfig struct {
	PKI struct {
		DisconnectInvalid bool `yaml:"disconnect_invalid"`
	} `yaml:"pki"`
	Tun      *Tun     `yaml:"tun,omitempty"`
	Firewall Firewall `yaml:"firewall"`
}

// Tun is the Nebula tun section: the routes that this host can use (plans/24).
type Tun struct {
	UnsafeRoutes []UnsafeRoute `yaml:"unsafe_routes"`
}

// UnsafeRoute is one Nebula unsafe route: a network through the overlay addresses of its gateways.
type UnsafeRoute struct {
	Route string `yaml:"route"`
	Via   []Via  `yaml:"via"`
	MTU   int    `yaml:"mtu,omitempty"` // the routes to the pools of a WireGuard bridge (plan 58 §3)
}

// Via is one gateway of an unsafe route.
type Via struct {
	Gateway string `yaml:"gateway"`
	Weight  int    `yaml:"weight"`
}

// YAML returns the configuration as YAML. The same configuration always gives the same bytes.
func (c *HostConfig) YAML() []byte {
	b, err := yaml.Marshal(c)
	if err != nil {
		panic(err) // only plain structs and strings
	}
	return b
}

// Admits reports whether an inbound rule of this host matches the host h, for any port and protocol: h can reach
// this host under the policy. The zone view of h contains the names of such hosts (plans/21, question 43). A rule
// with local_cidr admits traffic to a route, not to this host.
func (c *HostConfig) Admits(h Host) bool {
	for _, r := range c.Firewall.Inbound {
		if r.LocalCIDR != "" || r.CIDR != "" {
			continue
		}
		if r.Host == "any" || (r.Host != "" && r.Host == h.CertName) || (r.Group != "" && slices.Contains(h.Groups, r.Group)) {
			return true
		}
	}
	return false
}

// AdmitsAt reports whether an inbound rule of this host with a local_cidr that contains a matches the host h: h can
// reach the address a through this host (a WireGuard peer behind a bridge identity, plan 58).
func (c *HostConfig) AdmitsAt(h Host, a netip.Addr) bool {
	for _, r := range c.Firewall.Inbound {
		if p, err := netip.ParsePrefix(r.LocalCIDR); err == nil && p.Contains(a) && r.matchesHost(h) {
			return true
		}
	}
	return false
}

// ReachesAt reports whether an outbound rule of this host with a local_cidr that contains a matches the host h: from
// the address a (a WireGuard peer behind a bridge identity, plan 58 §5) this host sends to h.
func (c *HostConfig) ReachesAt(h Host, a netip.Addr) bool {
	for _, r := range c.Firewall.Outbound {
		if p, err := netip.ParsePrefix(r.LocalCIDR); err == nil && p.Contains(a) && r.matchesHost(h) {
			return true
		}
	}
	return false
}

// Hash returns the SHA-256 of YAML.
func (c *HostConfig) Hash() [32]byte { return sha256.Sum256(c.YAML()) }

// Output is the result of Compile.
type Output struct {
	Hosts    map[string]*HostConfig // by host ID
	Warnings []string
	// ExitUses are the exit nodes that the policy lets each host use (by host ID; names, sorted). The device
	// selects one; its agent makes the unsafe route (plans/24).
	ExitUses map[string][]string
	// RouteUses are the routes that each host can use (by host ID; names, sorted): its tun.unsafe_routes.
	RouteUses map[string][]string
}

// compiled is the state of one compilation.
type compiled struct {
	m        *Model
	byDevice map[string]*Host
	byNode   map[string]*Host
	byID     map[string]*Host
	routes   map[string]*Route
	out      *Output
	warn     map[string]bool
	// WireGuard (plan 58): the bridges by name, the outbound rules and the routes of the bridge identities, and the
	// bridges whose pools each host needs a route to (by host ID).
	bridges      map[string]*Bridge
	bridgeOut    map[string]map[FirewallRule]bool
	bridgeRoutes map[string]map[string]bool
	pools        map[string]map[string]bool
}

func (c *compiled) warnf(format string, args ...any) { c.warn[fmt.Sprintf(format, args...)] = true }

// Compile makes the configuration of each host of the model.
func Compile(p *Policy, m *Model) (*Output, error) {
	if err := validateModel(m); err != nil {
		return nil, err
	}
	if err := validateBridges(m); err != nil {
		return nil, err
	}
	c := &compiled{m: m, byDevice: map[string]*Host{}, byNode: map[string]*Host{}, byID: map[string]*Host{}, routes: map[string]*Route{},
		out: &Output{Hosts: map[string]*HostConfig{}}, warn: map[string]bool{}, bridges: map[string]*Bridge{},
		bridgeOut: map[string]map[FirewallRule]bool{}, bridgeRoutes: map[string]map[string]bool{},
		pools: map[string]map[string]bool{}}
	inbound := map[string]map[FirewallRule]bool{}
	for i := range m.Hosts {
		h := &m.Hosts[i]
		inbound[h.ID] = map[FirewallRule]bool{}
		c.byID[h.ID] = h
		if h.Device != "" {
			c.byDevice[h.Device] = h
		}
		if h.Server && h.Node != "" {
			c.byNode[h.Node] = h
		}
		if h.Bridge != "" {
			c.bridgeOut[h.ID], c.bridgeRoutes[h.ID] = map[FirewallRule]bool{}, map[string]bool{}
		}
	}
	for i := range m.Bridges {
		c.bridges[m.Bridges[i].Name] = &m.Bridges[i]
	}
	for i := range m.Routes {
		c.routes[m.Routes[i].Name] = &m.Routes[i]
	}
	exits := map[string]*Exit{}
	for i := range m.Exits {
		exits[m.Exits[i].Name] = &m.Exits[i]
	}
	exitUses := map[string]map[string]bool{}
	uses := map[string]map[string]bool{} // host ID -> the names of the routes that it can use

	// Policy rules: for each destination host, each source selector and each port item, one rule.
	for _, r := range p.Rules {
		var dsts []*Host
		for i := range m.Hosts {
			if h := &m.Hosts[i]; h.Operational && matchesDestination(r.To, h) &&
				(!c.restrictedHost(h) || matchesAny(withoutDevices(r.To), h)) { // S-114: not by its name
				dsts = append(dsts, h)
			}
		}
		// Routes (plans/24): the rules go to the gateways, with local_cidr for each network of the route.
		type routeDst struct {
			gw   *Host
			cidr string
		}
		var routeDsts []routeDst
		var routes []*Route
		for _, sel := range r.To {
			if sel.Kind != KindRoute {
				continue
			}
			rt := c.routes[sel.Name]
			if rt == nil {
				c.warnf("line %d: route %s does not exist; the rule does not apply to it", r.Line, sel.Name)
				continue
			}
			gws := c.gateways(rt)
			if len(gws) == 0 {
				c.warnf("line %d: route %s has no gateway with an operational certificate", r.Line, sel.Name)
				continue
			}
			routes = append(routes, rt)
			for _, gw := range gws {
				for _, p := range rt.CIDRs {
					routeDsts = append(routeDsts, routeDst{gw, p.String()})
				}
			}
		}
		// Exit nodes (plans/24, ADR-0027): the rules go to the exit node, with local_cidr for each public range.
		for _, sel := range r.To {
			if sel.Kind != KindExit {
				continue
			}
			ex := exits[sel.Name]
			if ex == nil {
				c.warnf("line %d: exit node %s does not exist; the rule does not apply to it", r.Line, sel.Name)
				continue
			}
			h := c.byID[ex.HostID]
			if h == nil || !h.Operational {
				c.warnf("line %d: exit node %s has no operational certificate", r.Line, sel.Name)
				continue
			}
			for _, p := range PublicRanges() {
				routeDsts = append(routeDsts, routeDst{h, p.String()})
			}
			for i := range m.Hosts {
				if src := &m.Hosts[i]; src.Operational && src.ID != h.ID && c.isSource(r.From, src) {
					if exitUses[src.ID] == nil {
						exitUses[src.ID] = map[string]bool{}
					}
					exitUses[src.ID][ex.Name] = true
				}
			}
		}
		if len(routes) > 0 {
			for i := range m.Hosts {
				if h := &m.Hosts[i]; h.Operational && c.isSource(r.From, h) {
					for _, rt := range routes {
						if uses[h.ID] == nil {
							uses[h.ID] = map[string]bool{}
						}
						uses[h.ID][rt.Name] = true
					}
				}
			}
		}
		if len(dsts) > LargeEffect {
			c.warnf("line %d: the rule reaches %d hosts", r.Line, len(dsts))
		}
		if slices.Contains(r.From, Selector{Kind: KindAny}) && slices.Contains(r.To, Selector{Kind: KindAny}) {
			c.warnf("line %d: the rule gives any to any", r.Line)
		}
		for _, src := range r.From {
			fr, ok := c.source(src, r.Line)
			if !ok {
				continue
			}
			for _, port := range r.Ports {
				fr.Port, fr.Proto = port.Range(), port.Proto
				for _, d := range dsts {
					inbound[d.ID][fr] = true
				}
				for _, d := range routeDsts {
					rule := fr
					rule.LocalCIDR = d.cidr
					inbound[d.gw.ID][rule] = true
				}
			}
		}
		c.wireGuardRule(r, dsts, routes, inbound)
	}

	// Invariants (plans/08 G7): each server node accepts all Magrathea certificates, also mg:bootstrap, at the
	// API port. The policy can not give anything to mg:bootstrap: its sources are never that group.
	api := strconv.Itoa(int(m.APIPort))
	for i := range m.Hosts {
		if h := &m.Hosts[i]; h.Server {
			inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupMember}] = true
			inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupBootstrap}] = true
			if m.Restricted {
				inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupNewDevice}] = true
			}
			if m.Consent {
				inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupRestricted}] = true
			}
			if m.Services {
				inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupService}] = true
			}
		}
	}

	// The destinations for the repair (plan 79 §4.8): the destination accepts the certificate name of a device that only
	// gatekeepers restrict. The outbound side is the default rule, or strictOutbound from these inbound rules. A
	// destination that is a server node, restricted, a bridge identity or without an operational certificate gets no
	// rule.
	for i := range m.Hosts {
		h := &m.Hosts[i]
		if !h.Operational || !slices.Equal(h.Groups, []string{GroupRestricted}) {
			continue
		}
		for _, r := range h.Repairs {
			d := c.byID[r.To]
			if d == nil || d.ID == h.ID || !d.Operational || d.Server || d.Bridge != "" || d.Service != "" ||
				c.restrictedHost(d) {
				continue
			}
			for _, p := range r.Ports {
				inbound[d.ID][FirewallRule{Port: strconv.Itoa(int(p)), Proto: r.Proto, Host: h.CertName}] = true
			}
		}
	}

	// The audience own (plan 61 §7.2): the other devices of the owner reach the ports of the service.
	for i := range m.Hosts {
		if h := &m.Hosts[i]; h.Service != "" && h.OwnUser != "" {
			for _, p := range h.OwnPorts {
				inbound[h.ID][FirewallRule{Port: strconv.Itoa(int(p)), Proto: ProtoTCP, Group: userPrefix + h.OwnUser}] = true
			}
		}
	}

	for i := range m.Hosts {
		h := &m.Hosts[i]
		hc := &HostConfig{}
		hc.PKI.DisconnectInvalid = true
		hc.Firewall.Inbound = sortRules(inbound[h.ID])
		if h.Bridge != "" {
			// A bridge identity (ADR-0090): only the rules of the peers, no default outbound rule.
			hc.Firewall.Outbound = sortRules(c.bridgeOut[h.ID])
			hc.Tun = c.unsafeRoutes(h, c.bridgeRoutes[h.ID])
			if err := CheckBridge(hc, h.UnsafeNetworks); err != nil {
				return nil, err
			}
			c.out.Hosts[h.ID] = hc
			continue
		}
		hc.Tun = c.unsafeRoutes(h, uses[h.ID])
		if pr := c.poolRoutes(h); len(pr) > 0 {
			if hc.Tun == nil {
				hc.Tun = &Tun{}
			}
			hc.Tun.UnsafeRoutes = append(hc.Tun.UnsafeRoutes, pr...)
		}
		if hc.Tun != nil {
			if c.out.RouteUses == nil {
				c.out.RouteUses = map[string][]string{}
			}
			for name := range uses[h.ID] {
				if rt := c.routes[name]; rt != nil && !slices.ContainsFunc(c.gateways(rt), func(g *Host) bool { return g.ID == h.ID }) {
					c.out.RouteUses[h.ID] = append(c.out.RouteUses[h.ID], name)
				}
			}
			sort.Strings(c.out.RouteUses[h.ID])
		}
		if h.Workload {
			hc.Firewall.Outbound = []FirewallRule{}
		} else if h.StrictOutbound {
			hc.Firewall.Outbound = c.strictOutbound(h, inbound)
		} else {
			// The Nebula convention. This is not a policy rule.
			hc.Firewall.Outbound = []FirewallRule{{Port: "any", Proto: ProtoAny, Host: "any"}}
		}
		// A gateway (plans/24): with unsafe networks in the certificate, a rule without local_cidr applies only to
		// the overlay addresses; traffic from the site must leave too (the nftables block of the agent decides).
		if len(h.UnsafeNetworks) > 0 {
			for i := range hc.Firewall.Outbound {
				hc.Firewall.Outbound[i].LocalCIDR = "any"
			}
		}
		if err := checkWildcards(h.ID, hc); err != nil {
			return nil, err
		}
		c.out.Hosts[h.ID] = hc
	}
	for id, names := range exitUses {
		if c.out.ExitUses == nil {
			c.out.ExitUses = map[string][]string{}
		}
		for n := range names {
			c.out.ExitUses[id] = append(c.out.ExitUses[id], n)
		}
		sort.Strings(c.out.ExitUses[id])
	}
	for w := range c.warn {
		c.out.Warnings = append(c.out.Warnings, w)
	}
	sort.Strings(c.out.Warnings)
	return c.out, nil
}

// checkWildcards refuses an inbound rule with the group any or the host any (F19): Nebula reads them as each host,
// also a bootstrap certificate. The compiler makes them only in the outbound rules (the Nebula convention).
func checkWildcards(id string, hc *HostConfig) error {
	for _, r := range hc.Firewall.Inbound {
		if r.Group == "any" || r.Host == "any" {
			return fmt.Errorf("policy: host %s: inbound rule %s is a Nebula wildcard", id, r)
		}
	}
	return nil
}

// restrictedHost reports whether h has only a group of a restriction (S-114): mg:restricted (the gate of the
// documents), or mg:new-device (auto-restricted) after the gate check/fixes-0.35. A device selector does not reach
// such a host, as source or destination: it reaches only the server nodes (for mg:new-device, group:mg:new-device
// stays the way of the policy).
func (c *compiled) restrictedHost(h *Host) bool {
	return slices.Equal(h.Groups, []string{GroupRestricted}) ||
		(c.m.Fixes035 && slices.Equal(h.Groups, []string{GroupNewDevice}))
}

// source returns the Nebula match of a source selector (plans/17). A device selector of a device without an
// operational certificate matches nothing: its bootstrap certificate must not get access.
func (c *compiled) source(s Selector, line int) (FirewallRule, bool) {
	switch s.Kind {
	case KindAny:
		return FirewallRule{Group: GroupMember}, true
	case KindGroup:
		if s.Name == "any" {
			// F19: Nebula reads the group any as each host. The name is reserved since release 0.13.
			c.warnf("line %d: group:any is a reserved name (Nebula reads it as each host); the rule does not apply", line)
			return FirewallRule{}, false
		}
		return FirewallRule{Group: s.Name}, true
	case KindUser:
		return FirewallRule{Group: userPrefix + s.Name}, true
	case KindWireGuard:
		return FirewallRule{}, false // the peers: wireGuardRule
	case KindNode:
		h := c.byNode[s.Name]
		if h == nil {
			c.warnf("line %d: server node %s is not active; the rule does not apply to it", line, s.Name)
			return FirewallRule{}, false
		}
		return FirewallRule{Host: h.CertName}, true
	}
	h := c.byDevice[s.Name]
	if h == nil || !h.Operational {
		c.warnf("line %d: device %s has no operational certificate; the rule does not apply to it", line, s.Name)
		return FirewallRule{}, false
	}
	if c.restrictedHost(h) {
		c.warnf("line %d: device %s is restricted (it reaches only the server nodes); the rule does not apply to it", line, s.Name)
		return FirewallRule{}, false
	}
	return FirewallRule{Host: h.CertName}, true
}

// strictOutbound makes the outbound rules of h from the inbound rules of the other hosts that accept h.
func (c *compiled) strictOutbound(h *Host, inbound map[string]map[FirewallRule]bool) []FirewallRule {
	groups, name := []string{GroupBootstrap}, ""
	if h.Operational {
		groups, name = h.Groups, h.CertName
	}
	out := map[FirewallRule]bool{}
	for i := range c.m.Hosts {
		peer := &c.m.Hosts[i]
		if peer.ID == h.ID {
			continue
		}
		for r := range inbound[peer.ID] {
			if (r.Host != "" && r.Host == name) || (r.Group != "" && slices.Contains(groups, r.Group)) {
				out[FirewallRule{Port: r.Port, Proto: r.Proto, Host: peer.CertName}] = true
			}
		}
	}
	return sortRules(out)
}

// gateways returns the gateways of a route that have an operational certificate.
func (c *compiled) gateways(rt *Route) []*Host {
	var out []*Host
	for _, g := range rt.Gateways {
		if h := c.byID[g.HostID]; h != nil && h.Operational && !c.restrictedHost(h) { // S-114: no networks of a route
			out = append(out, h)
		}
	}
	return out
}

// isSource reports whether a source selector of a rule matches h. A device selector of a device without an
// operational certificate matches nothing (as in source).
func (c *compiled) isSource(sels []Selector, h *Host) bool {
	for _, s := range sels {
		if s.Kind == KindDevice {
			if h.Device == s.Name && !c.restrictedHost(h) {
				return true
			}
			continue
		}
		if matchesAny([]Selector{s}, h) {
			return true
		}
	}
	return false
}

// unsafeRoutes returns the tun section of h: an unsafe route for each network of each route that h can use, via
// its gateways (the overlay address of the same IP version), sorted. A gateway of a route does not use it: it is
// in the site.
func (c *compiled) unsafeRoutes(h *Host, names map[string]bool) *Tun {
	var out []UnsafeRoute
	for _, rt := range c.m.Routes {
		if !names[rt.Name] {
			continue
		}
		gws := c.gateways(&rt)
		if slices.ContainsFunc(gws, func(g *Host) bool { return g.ID == h.ID }) {
			continue
		}
		for _, p := range rt.CIDRs {
			u := UnsafeRoute{Route: p.String()}
			for _, gw := range gws {
				via := gw.IP4
				if p.Addr().Is6() {
					via = gw.IP6
				}
				if !via.IsValid() {
					continue
				}
				weight := 1
				for _, g := range rt.Gateways {
					if g.HostID == gw.ID {
						weight = g.Weight
					}
				}
				u.Via = append(u.Via, Via{Gateway: via.String(), Weight: weight})
			}
			if len(u.Via) > 0 {
				out = append(out, u)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return &Tun{UnsafeRoutes: out}
}

// withoutDevices returns the selectors without the device selectors (S-114).
func withoutDevices(sels []Selector) []Selector {
	var out []Selector
	for _, s := range sels {
		if s.Kind != KindDevice {
			out = append(out, s)
		}
	}
	return out
}

// matchesDestination is matchesAny for the destinations of a rule: any also selects the device of a Kubernetes
// Service (mg:service, plan 56 §11.1).
func matchesDestination(sels []Selector, h *Host) bool {
	if slices.Contains(h.Groups, GroupService) && slices.ContainsFunc(sels, func(s Selector) bool { return s.Kind == KindAny }) {
		return true
	}
	return matchesAny(sels, h)
}

func matchesAny(sels []Selector, h *Host) bool {
	for _, s := range sels {
		switch s.Kind {
		case KindAny:
			if slices.Contains(h.Groups, GroupMember) {
				return true
			}
		case KindGroup:
			if slices.Contains(h.Groups, s.Name) {
				return true
			}
		case KindUser:
			if slices.Contains(h.Groups, userPrefix+s.Name) {
				return true
			}
		case KindDevice:
			if h.Device == s.Name {
				return true
			}
		case KindNode:
			if h.Server && h.Node == s.Name {
				return true
			}
		}
	}
	return false
}

func sortRules(set map[FirewallRule]bool) []FirewallRule {
	out := make([]FirewallRule, 0, len(set))
	for r := range set {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b FirewallRule) int {
		return strings.Compare(a.principal()+"\x00"+a.Proto+"\x00"+a.Port+"\x00"+a.LocalCIDR+"\x00"+a.CIDR,
			b.principal()+"\x00"+b.Proto+"\x00"+b.Port+"\x00"+b.LocalCIDR+"\x00"+b.CIDR)
	})
	return out
}

func validateModel(m *Model) error {
	if m.APIPort == 0 {
		return errors.New("policy: model without API port")
	}
	ids, devices, names := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, h := range m.Hosts {
		switch {
		case h.ID == "" || ids[h.ID]:
			return fmt.Errorf("policy: host ID %q missing or twice", h.ID)
		case h.Device != "" && devices[h.Device]:
			return fmt.Errorf("policy: device name %q twice", h.Device)
		case h.Operational && (h.CertName == "" || names[h.CertName]):
			return fmt.Errorf("policy: certificate name %q missing or twice", h.CertName)
		case len(h.Repairs) > 0 && !validRepairs(h):
			return fmt.Errorf("policy: host %s: destinations for the repair only on an operational host with only %s, "+
				"with tcp or udp and ports 1 to 65535", h.ID, GroupRestricted)
		case (h.Service != "") != slices.Contains(h.Groups, GroupDeviceService):
			return fmt.Errorf("policy: host %s: %s only on the identity of a service", h.ID, GroupDeviceService)
		case h.Service != "" && (h.Server || h.Bridge != "" || slices.ContainsFunc(h.Groups, func(g string) bool {
			return g != GroupDeviceService && strings.HasPrefix(g, "mg:") || strings.HasPrefix(g, userPrefix)
		})):
			return fmt.Errorf("policy: service identity %s: only the groups of the service and %s", h.ID,
				GroupDeviceService)
		case (h.OwnUser != "" || len(h.OwnPorts) > 0) && (h.Service == "" || h.OwnUser == "" || len(h.OwnPorts) == 0 ||
			!label.MatchString(h.OwnUser) || slices.Contains(h.OwnPorts, 0)):
			return fmt.Errorf("policy: host %s: the audience own only on a service identity, with a login and ports", h.ID)
		case h.Operational && !slices.Contains(h.Groups, GroupMember) && !slices.Equal(h.Groups, []string{GroupNewDevice}) && h.Bridge == "" &&
			!slices.Equal(h.Groups, []string{GroupRestricted}) && !slices.Contains(h.Groups, GroupService) && h.Service == "":
			return fmt.Errorf("policy: host %s: operational certificate without %s", h.ID, GroupMember)
		case h.Workload && (h.Server || !h.StrictOutbound || len(h.UnsafeNetworks) > 0 ||
			(h.Operational && !slices.Contains(h.Groups, GroupService))):
			return fmt.Errorf("policy: host %s: an instance of a workload class only with %s and strict outbound", h.ID,
				GroupService)
		case slices.Contains(h.Groups, GroupService) && (slices.Contains(h.Groups, GroupMember) || h.Server):
			return fmt.Errorf("policy: host %s: %s with %s or on a server node", h.ID, GroupService, GroupMember)
		case h.Server && (slices.Contains(h.Groups, GroupNewDevice) || slices.Contains(h.Groups, GroupRestricted)):
			return fmt.Errorf("policy: server node %s with a group of a restricted device", h.ID)
		case h.Server && !h.Operational:
			return fmt.Errorf("policy: server node %s without an operational certificate", h.ID)
		case slices.Contains(h.Groups, GroupBootstrap):
			return fmt.Errorf("policy: host %s: %s in an operational certificate", h.ID, GroupBootstrap)
		}
		ids[h.ID], devices[h.Device], names[h.CertName] = true, h.Device != "", true
	}
	return nil
}

// validRepairs reports whether the destinations for the repair of h are valid: h is an operational device with only
// GroupRestricted, and each destination has a host, tcp or udp, and ports 1 to 65535.
func validRepairs(h Host) bool {
	if !h.Operational || h.Server || h.Device == "" || !slices.Equal(h.Groups, []string{GroupRestricted}) {
		return false
	}
	for _, r := range h.Repairs {
		if r.To == "" || (r.Proto != ProtoTCP && r.Proto != ProtoUDP) || len(r.Ports) == 0 ||
			slices.Contains(r.Ports, 0) || slices.ContainsFunc(r.Ports, func(p uint32) bool { return p > 65535 }) {
			return false
		}
	}
	return true
}
