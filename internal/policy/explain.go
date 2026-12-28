package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Explanation answers "can host A reach host B with this protocol and port?" (plans/22): Nebula lets the packet
// out of A (an outbound rule of A) and into B (an inbound rule of B).
type Explanation struct {
	Allowed  bool
	Reason   string
	Inbound  []FirewallRule // the inbound rules of B that admit A
	Outbound []FirewallRule // the outbound rules of A that let the packet go to B
	Lines    []int          // the policy lines that give B such an inbound rule; empty: an invariant of Magrathea
}

// matchesHost reports whether the principal of the rule is the host h.
func (r FirewallRule) matchesHost(h Host) bool {
	return r.Host == "any" || (r.Host != "" && r.Host == h.CertName) || (r.Group != "" && slices.Contains(h.Groups, r.Group))
}

// Related reports whether the policy gives the hosts a and b a tunnel: one of them is a server node, or an inbound rule
// of one of them matches the other one, also for a route, an exit node or a WireGuard peer behind it (local_cidr).
func (o *Output) Related(a, b Host) bool {
	matches := func(to, from Host) bool {
		c := o.Hosts[to.ID]
		return c != nil && from.Operational &&
			slices.ContainsFunc(c.Firewall.Inbound, func(r FirewallRule) bool { return r.matchesHost(from) })
	}
	return a.Server || b.Server || matches(a, b) || matches(b, a)
}

// AdmitsPort reports whether an inbound rule of this host (without local_cidr) admits h at the protocol and port.
func (c *HostConfig) AdmitsPort(h Host, proto string, port int) bool {
	for _, r := range c.Firewall.Inbound {
		if r.LocalCIDR == "" && r.matchesHost(h) && r.matchesPort(proto, port) {
			return true
		}
	}
	return false
}

// matchesPort reports whether the rule covers the protocol and the port (ICMP: no port).
func (r FirewallRule) matchesPort(proto string, port int) bool {
	if r.Proto != ProtoAny && r.Proto != proto {
		return false
	}
	if proto == ProtoICMP || r.Port == "" || r.Port == "any" {
		return true
	}
	from, to, isRange := strings.Cut(r.Port, "-")
	lo, err1 := strconv.Atoi(from)
	hi := lo
	var err2 error
	if isRange {
		hi, err2 = strconv.Atoi(to)
	}
	return err1 == nil && err2 == nil && port >= lo && port <= hi
}

// Explain explains the reachability from the host fromID to the host toID with proto (tcp, udp, icmp) and port.
// out is the compiled output of p for m.
func Explain(p *Policy, m *Model, out *Output, fromID, toID, proto string, port int) *Explanation {
	e := &Explanation{}
	var from, to *Host
	for i := range m.Hosts {
		switch m.Hosts[i].ID {
		case fromID:
			from = &m.Hosts[i]
		case toID:
			to = &m.Hosts[i]
		}
	}
	switch {
	case from == nil || to == nil:
		e.Reason = "unknown host"
		return e
	case fromID == toID:
		e.Reason = "the same host"
		return e
	case !from.Operational:
		e.Reason = "the source has only the bootstrap certificate (pending or quarantined): it reaches only the API of the server nodes"
		if !to.Server {
			return e
		}
		// The bootstrap certificate has only this group (the model gives a host without it no groups).
		boot := *from
		boot.Groups = []string{GroupBootstrap}
		from = &boot
	case !to.Operational:
		e.Reason = "the target has only the bootstrap certificate (pending or quarantined)"
		return e
	}
	inbound := func(o *Output) []FirewallRule {
		var rs []FirewallRule
		for _, r := range o.Hosts[toID].Firewall.Inbound {
			// A rule with local_cidr admits traffic to a route, not to the host (plans/24).
			if r.LocalCIDR == "" && r.matchesHost(*from) && r.matchesPort(proto, port) {
				rs = append(rs, r)
			}
		}
		return rs
	}
	e.Inbound = inbound(out)
	for _, r := range out.Hosts[fromID].Firewall.Outbound {
		if r.matchesHost(*to) && r.matchesPort(proto, port) {
			e.Outbound = append(e.Outbound, r)
		}
	}
	e.Allowed = len(e.Inbound) > 0 && len(e.Outbound) > 0
	switch {
	case len(e.Inbound) == 0:
		e.Reason = "no inbound rule of the target admits the source: the policy denies it (default deny)"
	case len(e.Outbound) == 0:
		e.Reason = "the source has strict outbound rules, and none lets the packet go to the target"
	default:
		e.Reason = "allowed"
	}
	if len(e.Inbound) == 0 {
		return e
	}
	// The lines: each rule alone, compiled with the same model. An inbound rule that the empty policy also gives
	// comes from an invariant of Magrathea (for example the API of the server nodes), not from a line.
	if empty, err := Compile(&Policy{}, m); err == nil && len(inbound(empty)) > 0 {
		return e
	}
	for _, r := range p.Rules {
		one, err := Compile(&Policy{Rules: []Rule{r}}, m)
		if err == nil && len(inbound(one)) > 0 {
			e.Lines = append(e.Lines, r.Line)
		}
	}
	return e
}
