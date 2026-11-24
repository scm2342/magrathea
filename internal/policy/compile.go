package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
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
	userPrefix     = "u:"
)

// LargeEffect is the number of destination hosts above which a rule gets a warning (plans/17).
const LargeEffect = 50

// Names are the groups, users (logins) and devices that exist. Check uses them.
type Names struct {
	Groups, Users, Devices map[string]bool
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
	CertName string   // name of the operational certificate (plans/02: the FQDN)
	Groups   []string // groups of the operational certificate (with mg:member and u:<owner>)
	// Operational: the host has an operational certificate (an active device, or a node). Other hosts have only
	// the bootstrap certificate (group mg:bootstrap); the policy never selects them.
	Operational    bool
	Server         bool // a Magrathea server node: the invariants of the API port
	StrictOutbound bool // outbound rules only from the inbound rules of the peers (plans/02)
}

// Model is the input of the compiler besides the policy.
type Model struct {
	Hosts   []Host
	APIPort uint16 // TCP port of the Magrathea API on the overlay IP of the server nodes
}

// FirewallRule is one Nebula firewall rule. Exactly one of Host and Group is set.
type FirewallRule struct {
	Port  string `yaml:"port,omitempty"` // empty for ICMP
	Proto string `yaml:"proto"`
	Host  string `yaml:"host,omitempty"`
	Group string `yaml:"group,omitempty"`
}

func (r FirewallRule) principal() string {
	if r.Host != "" {
		return "host:" + r.Host
	}
	return "group:" + r.Group
}

func (r FirewallRule) String() string { return r.principal() + " " + portText(r.Proto, r.Port) }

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
	Firewall Firewall `yaml:"firewall"`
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
// this host under the policy. The zone view of h contains the names of such hosts (plans/21, question 43).
func (c *HostConfig) Admits(h Host) bool {
	for _, r := range c.Firewall.Inbound {
		if r.Host == "any" || (r.Host != "" && r.Host == h.CertName) || (r.Group != "" && slices.Contains(h.Groups, r.Group)) {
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
}

// compiled is the state of one compilation.
type compiled struct {
	m        *Model
	byDevice map[string]*Host
	out      *Output
	warn     map[string]bool
}

func (c *compiled) warnf(format string, args ...any) { c.warn[fmt.Sprintf(format, args...)] = true }

// Compile makes the configuration of each host of the model.
func Compile(p *Policy, m *Model) (*Output, error) {
	if err := validateModel(m); err != nil {
		return nil, err
	}
	c := &compiled{m: m, byDevice: map[string]*Host{}, out: &Output{Hosts: map[string]*HostConfig{}}, warn: map[string]bool{}}
	inbound := map[string]map[FirewallRule]bool{}
	for i := range m.Hosts {
		h := &m.Hosts[i]
		inbound[h.ID] = map[FirewallRule]bool{}
		if h.Device != "" {
			c.byDevice[h.Device] = h
		}
	}

	// Policy rules: for each destination host, each source selector and each port item, one rule.
	for _, r := range p.Rules {
		var dsts []*Host
		for i := range m.Hosts {
			if h := &m.Hosts[i]; h.Operational && matchesAny(r.To, h) {
				dsts = append(dsts, h)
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
			}
		}
	}

	// Invariants (plans/08 G7): each server node accepts all Magrathea certificates, also mg:bootstrap, at the
	// API port. The policy can not give anything to mg:bootstrap: its sources are never that group.
	api := strconv.Itoa(int(m.APIPort))
	for i := range m.Hosts {
		if h := &m.Hosts[i]; h.Server {
			inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupMember}] = true
			inbound[h.ID][FirewallRule{Port: api, Proto: ProtoTCP, Group: GroupBootstrap}] = true
		}
	}

	for i := range m.Hosts {
		h := &m.Hosts[i]
		hc := &HostConfig{}
		hc.PKI.DisconnectInvalid = true
		hc.Firewall.Inbound = sortRules(inbound[h.ID])
		if h.StrictOutbound {
			hc.Firewall.Outbound = c.strictOutbound(h, inbound)
		} else {
			// The Nebula convention. This is not a policy rule.
			hc.Firewall.Outbound = []FirewallRule{{Port: "any", Proto: ProtoAny, Host: "any"}}
		}
		c.out.Hosts[h.ID] = hc
	}
	for w := range c.warn {
		c.out.Warnings = append(c.out.Warnings, w)
	}
	sort.Strings(c.out.Warnings)
	return c.out, nil
}

// source returns the Nebula match of a source selector (plans/17). A device selector of a device without an
// operational certificate matches nothing: its bootstrap certificate must not get access.
func (c *compiled) source(s Selector, line int) (FirewallRule, bool) {
	switch s.Kind {
	case KindAny:
		return FirewallRule{Group: GroupMember}, true
	case KindGroup:
		return FirewallRule{Group: s.Name}, true
	case KindUser:
		return FirewallRule{Group: userPrefix + s.Name}, true
	}
	h := c.byDevice[s.Name]
	if h == nil || !h.Operational {
		c.warnf("line %d: device %s has no operational certificate; the rule does not apply to it", line, s.Name)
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
		return strings.Compare(a.principal()+"\x00"+a.Proto+"\x00"+a.Port, b.principal()+"\x00"+b.Proto+"\x00"+b.Port)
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
		case h.Operational && !slices.Contains(h.Groups, GroupMember):
			return fmt.Errorf("policy: host %s: operational certificate without %s", h.ID, GroupMember)
		case h.Server && !h.Operational:
			return fmt.Errorf("policy: server node %s without an operational certificate", h.ID)
		case slices.Contains(h.Groups, GroupBootstrap):
			return fmt.Errorf("policy: host %s: %s in an operational certificate", h.ID, GroupBootstrap)
		}
		ids[h.ID], devices[h.Device], names[h.CertName] = true, h.Device != "", true
	}
	return nil
}
