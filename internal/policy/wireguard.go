package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// KindWireGuard selects the peers of a WireGuard bridge (plan 58 §2, ADR-0090), as a source and as a destination.
const KindWireGuard = "wireguard"

// GroupWireGuardBridge is the only group of the Nebula identity of a WireGuard bridge (ADR-0090). The policy can not
// select it, and any (mg:member) does not include it: a peer reaches only what a rule for the peer permits.
const GroupWireGuardBridge = "mg:wireguard-bridge"

// wireGuardMTU is the MTU of the routes to the pools (plan 58 §3): WireGuard inside the Nebula device of the bridge.
const wireGuardMTU = 1280

// Bridge is a WireGuard bridge of the model: its Nebula identity (a host of the model with Bridge = Name) and its
// pools.
type Bridge struct {
	Name, HostID string
	Pool4, Pool6 netip.Prefix
}

// Peer is an active WireGuard peer of the model (the statemodel leaves out pending, stopped and ended peers).
type Peer struct {
	ID, Name, Bridge string
	Login            string // the login of the owner; empty for a peer of a profile (its DNS name, plan 58 §2)
	// Groups: with the offer setting inherit, the groups of the owner (with u:<login>); else none. Never a system
	// group.
	Groups   []string
	IP4, IP6 netip.Addr
}

// UsesWireGuard reports whether a rule names the peers of a bridge.
func (p *Policy) UsesWireGuard() bool {
	for _, r := range p.Rules {
		for _, s := range slices.Concat(r.From, r.To) {
			if s.Kind == KindWireGuard {
				return true
			}
		}
	}
	return false
}

// peerSet is the part of a selector list that selects peers, for each bridge: the addresses as prefixes (the pools for
// wireguard:<bridge>, else a /32 and a /128 for each peer).
type peerSet map[string][]netip.Prefix

// peers returns the peers that the selectors select. any never selects a peer (ADR-0090).
func (c *compiled) peers(sels []Selector) peerSet {
	out, whole := peerSet{}, map[string]bool{}
	for _, s := range sels {
		if s.Kind == KindWireGuard {
			if b := c.bridges[s.Name]; b != nil {
				out[b.Name], whole[b.Name] = []netip.Prefix{b.Pool4, b.Pool6}, true
			}
		}
	}
	for _, p := range c.m.Peers {
		if whole[p.Bridge] {
			continue
		}
		if slices.ContainsFunc(sels, func(s Selector) bool {
			return (s.Kind == KindGroup && slices.Contains(p.Groups, s.Name)) ||
				(s.Kind == KindUser && slices.Contains(p.Groups, userPrefix+s.Name))
		}) {
			out[p.Bridge] = append(out[p.Bridge], netip.PrefixFrom(p.IP4, 32), netip.PrefixFrom(p.IP6, 128))
		}
	}
	return out
}

// wireGuardRule adds the rules and the routes of the peers of one policy rule (plan 58 §3).
func (c *compiled) wireGuardRule(r Rule, dsts []*Host, routes []*Route, inbound map[string]map[FirewallRule]bool) {
	from, to := c.peers(r.From), c.peers(r.To)
	if len(from) == 0 && len(to) == 0 {
		return
	}
	if len(from) > 0 && len(to) > 0 {
		c.warnf("line %d: traffic between two WireGuard peers is not possible; the rule does not apply to it (only to "+
			"the other sources)", r.Line)
	}
	if len(from) > 0 && slices.ContainsFunc(r.To, func(s Selector) bool { return s.Kind == KindExit }) {
		c.warnf("line %d: a WireGuard peer can not use an exit node; the rule does not apply to it", r.Line)
	}
	capable := func(h *Host) bool {
		if !h.FirewallCIDR {
			c.warnf("line %d: host %s has no support for WireGuard peers (device feature firewall-cidr); the rule does "+
				"not apply to it", r.Line, hostName(h))
		}
		return h.FirewallCIDR
	}
	for _, port := range r.Ports {
		base := FirewallRule{Port: port.Range(), Proto: port.Proto}
		// The peers as sources: the destination accepts the addresses of the peers; the bridge identity sends.
		for bridge, addrs := range from {
			bh := c.bridgeHost(bridge)
			if bh == nil {
				continue
			}
			for _, d := range dsts {
				if d.Bridge != "" || !capable(d) {
					continue
				}
				for _, a := range addrs {
					in := base
					in.CIDR = a.String()
					inbound[d.ID][in] = true
					out := base
					out.Host, out.LocalCIDR = d.CertName, a.String()
					c.bridgeOut[bh.ID][out] = true
				}
				c.usePool(d.ID, bridge)
			}
			for _, rt := range routes {
				for _, gw := range c.gateways(rt) {
					if !capable(gw) {
						continue
					}
					for _, a := range addrs {
						for _, n := range rt.CIDRs {
							if n.Addr().Is4() != a.Addr().Is4() {
								continue
							}
							in := base
							in.CIDR, in.LocalCIDR = a.String(), n.String()
							inbound[gw.ID][in] = true
							out := base
							out.CIDR, out.LocalCIDR = n.String(), a.String()
							c.bridgeOut[bh.ID][out] = true
						}
					}
					c.usePool(gw.ID, bridge)
				}
				c.bridgeRoutes[bh.ID][rt.Name] = true
			}
		}
		// The peers as destinations: the bridge identity accepts the sources for the addresses of the peers. With
		// peers also among the sources (S-428), only the hosts of the rule: the traffic between two peers is not
		// possible (the warning above).
		if len(to) == 0 {
			continue
		}
		for _, src := range r.From {
			fr, ok := c.source(src, r.Line)
			if !ok {
				continue
			}
			fr.Port, fr.Proto = base.Port, base.Proto
			for bridge, addrs := range to {
				bh := c.bridgeHost(bridge)
				if bh == nil {
					continue
				}
				for _, a := range addrs {
					in := fr
					in.LocalCIDR = a.String()
					inbound[bh.ID][in] = true
				}
			}
		}
		for i := range c.m.Hosts {
			h := &c.m.Hosts[i]
			if !h.Operational || h.Bridge != "" || !c.isSource(r.From, h) || !capable(h) {
				continue
			}
			for bridge := range to {
				c.usePool(h.ID, bridge)
			}
		}
	}
}

// bridgeHost returns the operational bridge identity of a bridge, or nil.
func (c *compiled) bridgeHost(name string) *Host {
	b := c.bridges[name]
	if b == nil {
		return nil
	}
	if h := c.byID[b.HostID]; h != nil && h.Operational && h.Bridge == name {
		return h
	}
	return nil
}

// usePool records that a host needs the route to the pools of a bridge.
func (c *compiled) usePool(hostID, bridge string) {
	if c.pools[hostID] == nil {
		c.pools[hostID] = map[string]bool{}
	}
	c.pools[hostID][bridge] = true
}

// poolRoutes returns the routes of a host to the pools of the bridges, through the bridge identity, with the MTU of
// WireGuard.
func (c *compiled) poolRoutes(h *Host) []UnsafeRoute {
	var out []UnsafeRoute
	for _, b := range c.m.Bridges {
		bh := c.bridgeHost(b.Name)
		if !c.pools[h.ID][b.Name] || bh == nil {
			continue
		}
		for _, p := range []netip.Prefix{b.Pool4, b.Pool6} {
			via := bh.IP4
			if p.Addr().Is6() {
				via = bh.IP6
			}
			if p.IsValid() && via.IsValid() {
				out = append(out, UnsafeRoute{Route: p.String(), Via: []Via{{Gateway: via.String(), Weight: 1}},
					MTU: wireGuardMTU})
			}
		}
	}
	return out
}

// hostName is the name of a host for a warning.
func hostName(h *Host) string {
	if h.Device != "" {
		return h.Device
	}
	if h.Node != "" {
		return h.Node
	}
	return h.ID
}

// CheckBridge checks the configuration of a bridge identity (ADR-0090): each rule has a local_cidr inside the pools of
// the bridge, no rule has any as its host or group, and there is no other rule. The compiler, the server and the agent
// of the bridge call it.
func CheckBridge(hc *HostConfig, pools []netip.Prefix) error {
	for _, r := range slices.Concat(hc.Firewall.Inbound, hc.Firewall.Outbound) {
		if r.Host == "any" || r.Group == "any" || r.CIDR == "any" || r.LocalCIDR == "" || r.LocalCIDR == "any" {
			return fmt.Errorf("policy: bridge identity: rule %s without the address of a peer", r)
		}
		p, err := netip.ParsePrefix(r.LocalCIDR)
		if err != nil || !slices.ContainsFunc(pools, func(q netip.Prefix) bool {
			return q.Bits() <= p.Bits() && q.Contains(p.Addr())
		}) {
			return fmt.Errorf("policy: bridge identity: rule %s outside the pools %v", r, pools)
		}
	}
	return nil
}

// validateBridges checks the bridges and the peers of the model.
func validateBridges(m *Model) error {
	hosts := map[string]*Host{}
	for i := range m.Hosts {
		h := &m.Hosts[i]
		hosts[h.ID] = h
		bridgeGroup := slices.Contains(h.Groups, GroupWireGuardBridge)
		switch {
		case h.Bridge == "" && bridgeGroup:
			return fmt.Errorf("policy: host %s: %s without a bridge", h.ID, GroupWireGuardBridge)
		case h.Bridge != "" && (!slices.Equal(h.Groups, []string{GroupWireGuardBridge}) || h.Server || h.Device != "" ||
			h.Node != "" || h.StrictOutbound):
			return fmt.Errorf("policy: bridge identity %s: only the group %s", h.ID, GroupWireGuardBridge)
		}
	}
	bridges := map[string]*Bridge{}
	for i := range m.Bridges {
		b := &m.Bridges[i]
		h := hosts[b.HostID]
		switch {
		case bridges[b.Name] != nil:
			return fmt.Errorf("policy: bridge %q twice", b.Name)
		case h == nil || h.Bridge != b.Name:
			return fmt.Errorf("policy: bridge %s without its identity", b.Name)
		case !b.Pool4.Addr().Is4() || !b.Pool6.Addr().Is6() ||
			!slices.Equal(h.UnsafeNetworks, []netip.Prefix{b.Pool4, b.Pool6}):
			return fmt.Errorf("policy: bridge %s: the pools %s %s are not the unsafe networks of its identity", b.Name,
				b.Pool4, b.Pool6)
		}
		for _, o := range bridges { // S-414: no shared pool
			if o.Pool4.Overlaps(b.Pool4) || o.Pool6.Overlaps(b.Pool6) {
				return fmt.Errorf("policy: bridges %s and %s share a pool", o.Name, b.Name)
			}
		}
		for i := range m.Hosts { // S-414: the identity has its own address
			o := &m.Hosts[i]
			if o.ID != h.ID && ((h.IP4.IsValid() && o.IP4 == h.IP4) || (h.IP6.IsValid() && o.IP6 == h.IP6)) {
				return fmt.Errorf("policy: bridge %s: the address of its identity is the address of %s", b.Name, o.ID)
			}
		}
		bridges[b.Name] = b
	}
	ids := map[string]bool{}
	for _, p := range m.Peers {
		b := bridges[p.Bridge]
		switch {
		case ids[p.ID]:
			return fmt.Errorf("policy: peer %s twice", p.ID)
		case b == nil:
			return fmt.Errorf("policy: peer %s: no bridge %q", p.ID, p.Bridge)
		case !b.Pool4.Contains(p.IP4) || !b.Pool6.Contains(p.IP6):
			return fmt.Errorf("policy: peer %s: addresses outside the pools of its bridge", p.ID)
		case slices.ContainsFunc(p.Groups, func(g string) bool { return strings.HasPrefix(g, "mg:") }):
			return fmt.Errorf("policy: peer %s with a system group", p.ID)
		}
		ids[p.ID] = true
	}
	return nil
}
