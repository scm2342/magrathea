// Package policy implements the policy language (.mgpolicy) and its compiler (plans/17).
//
// The compiler is a pure function of the policy and a model of the hosts. It is deterministic and has a version
// (CompilerVersion): a change of its output for the same input is a new compiler version and a new version of the
// Raft command ApplyChangeSet (plans/16, plans/17).
package policy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Limits of Phase 1 (plans/17).
const (
	MaxText  = 1 << 20
	MaxRules = 10000
	// maxErrors is the number of errors that Parse reports.
	maxErrors = 50
)

// Selector kinds.
const (
	KindAny    = "any"
	KindGroup  = "group"
	KindUser   = "user"
	KindDevice = "device"
	KindNode   = "node"  // a server node, by its name (plans/17, question 116)
	KindRoute  = "route" // only a destination: the networks of a route, through its gateways (plans/24)
	KindExit   = "exit"  // only a destination: the public address ranges through an exit node (plans/24)
)

// Protocols of a port item.
const (
	ProtoAny  = "any"
	ProtoICMP = "icmp"
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
)

// Selector selects hosts: any, or kind:name.
type Selector struct {
	Kind string
	Name string // empty for any
}

func (s Selector) String() string {
	if s.Kind == KindAny {
		return KindAny
	}
	return s.Kind + ":" + s.Name
}

// PortItem is one item of the port list. For any and icmp, From and To are 0.
type PortItem struct {
	Proto    string
	From, To uint16
}

func (p PortItem) String() string {
	switch p.Proto {
	case ProtoAny, ProtoICMP:
		return p.Proto
	}
	return p.Proto + "/" + p.Range()
}

// Range returns the port range in the Nebula format: "22", "20-30" or "any". ICMP has no port: Nebula 1.12 warns
// about a port in an ICMP rule, so the rule has none ("").
func (p PortItem) Range() string {
	switch {
	case p.Proto == ProtoICMP:
		return ""
	case p.Proto == ProtoAny:
		return "any"
	case p.From == p.To:
		return strconv.Itoa(int(p.From))
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

// Rule is one allow rule.
type Rule struct {
	Line  int
	From  []Selector
	To    []Selector
	Ports []PortItem
}

// Policy is a parsed policy.
type Policy struct {
	Rules []Rule
}

// Uses reports whether a rule of the policy has a selector of the kind.
func (p *Policy) Uses(kind string) bool {
	for _, r := range p.Rules {
		for _, s := range r.From {
			if s.Kind == kind {
				return true
			}
		}
		for _, s := range r.To {
			if s.Kind == kind {
				return true
			}
		}
	}
	return false
}

// Error is an error at a line of the policy text.
type Error struct {
	Line int
	Msg  string
}

func (e Error) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// Errors is a list of errors, sorted by line.
type Errors []Error

func (es Errors) Error() string {
	var b strings.Builder
	for i, e := range es {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(e.Error())
	}
	return b.String()
}

var (
	label     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	aroundSep = regexp.MustCompile(`\s*,\s*`)
)

// Parse parses a policy text. It returns all errors (up to a limit) as Errors.
func Parse(text string) (*Policy, error) {
	if len(text) > MaxText {
		return nil, Errors{{0, fmt.Sprintf("policy text longer than %d bytes", MaxText)}}
	}
	p := &Policy{}
	var errs Errors
	for i, line := range strings.Split(text, "\n") {
		if len(errs) >= maxErrors {
			break
		}
		n := i + 1
		if c := strings.IndexByte(line, '#'); c >= 0 {
			line = line[:c]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		r, err := parseRule(line)
		if err != nil {
			errs = append(errs, Error{n, err.Error()})
			continue
		}
		r.Line = n
		p.Rules = append(p.Rules, r)
	}
	if len(p.Rules) > MaxRules {
		errs = append(errs, Error{0, fmt.Sprintf("more than %d rules", MaxRules)})
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return p, nil
}

// parseRule parses: allow from <selectors> to <selectors> <ports>. Lists are separated by commas, with optional
// spaces around the commas.
func parseRule(line string) (Rule, error) {
	f := strings.Fields(aroundSep.ReplaceAllString(line, ","))
	if len(f) != 6 || f[0] != "allow" || f[1] != "from" || f[3] != "to" {
		return Rule{}, fmt.Errorf("expected: allow from <selectors> to <selectors> <ports>")
	}
	from, err := parseSelectors(f[2], false)
	if err != nil {
		return Rule{}, err
	}
	to, err := parseSelectors(f[4], true)
	if err != nil {
		return Rule{}, err
	}
	ports, err := parsePorts(f[5])
	if err != nil {
		return Rule{}, err
	}
	return Rule{From: from, To: to, Ports: ports}, nil
}

func parseSelectors(s string, destination bool) ([]Selector, error) {
	var out []Selector
	seen := map[Selector]bool{}
	for _, item := range strings.Split(s, ",") {
		sel, err := parseSelector(item, destination)
		if err != nil {
			return nil, err
		}
		if !seen[sel] {
			seen[sel] = true
			out = append(out, sel)
		}
	}
	return out, nil
}

// ServiceDevice reports whether the name is the name of the device of a Kubernetes Service: <svc>.<ns>.<cluster>,
// three DNS labels (plan 56 §7.1). Only such a device has a name with dots.
func ServiceDevice(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return false
		}
	}
	return true
}

// ServiceIdentity reports whether the name is the device name of the identity of a service of a device of a profile:
// <svc>.<device>, two DNS labels (plan 61 §6). The identity of a service of a device of a user has three labels
// (<svc>.<device>.<login>), as the device of a Kubernetes Service.
func ServiceIdentity(name string) bool {
	parts := strings.Split(name, ".")
	return len(parts) == 2 && label.MatchString(parts[0]) && label.MatchString(parts[1])
}

// UsesServiceDevice reports whether a rule has the device of a Kubernetes Service (the feature gate of plan 56).
func (p *Policy) UsesServiceDevice() bool {
	for _, r := range p.Rules {
		for _, s := range r.To {
			if s.Kind == KindDevice && ServiceDevice(s.Name) {
				return true
			}
		}
	}
	return false
}

func parseSelector(s string, destination bool) (Selector, error) {
	if s == KindAny {
		return Selector{Kind: KindAny}, nil
	}
	kind, name, ok := strings.Cut(s, ":")
	if !ok {
		return Selector{}, fmt.Errorf("selector %q: expected any or kind:name", s)
	}
	switch kind {
	case KindGroup, KindUser, KindDevice, KindNode, KindWireGuard:
	case KindRoute, KindExit:
		if !destination {
			return Selector{}, fmt.Errorf("selector %q: %s is only permitted after to", s, kind)
		}
	case "tag":
		return Selector{}, fmt.Errorf("selector %q: tag is not available in this version", s)
	default:
		return Selector{}, fmt.Errorf("selector %q: unknown kind %q", s, kind)
	}
	if kind == KindDevice && (ServiceDevice(name) || ServiceIdentity(name)) {
		// The device of a Kubernetes Service (plan 56 §7.1, §11.1) or the identity of a service of a device (plan 61 §6,
		// <svc>.<device> or <svc>.<device>.<login>): only a destination.
		if !destination {
			return Selector{}, fmt.Errorf("selector %q: the device of a service is only permitted after to", s)
		}
		return Selector{Kind: kind, Name: name}, nil
	}
	if !label.MatchString(name) && !(kind == KindGroup && name == GroupNewDevice) {
		return Selector{}, fmt.Errorf("selector %q: %q is not a DNS label", s, name)
	}
	return Selector{Kind: kind, Name: name}, nil
}

func parsePorts(s string) ([]PortItem, error) {
	var out []PortItem
	seen := map[PortItem]bool{}
	prevProto := ""
	for _, item := range strings.Split(s, ",") {
		var p PortItem
		switch {
		case item == ProtoAny || item == ProtoICMP:
			p = PortItem{Proto: item}
		default:
			proto, rng, hasProto := strings.Cut(item, "/")
			if !hasProto {
				rng, proto = proto, prevProto
				if proto != ProtoTCP && proto != ProtoUDP {
					return nil, fmt.Errorf("port %q: a range without a protocol needs a tcp or udp item before it", item)
				}
			} else if proto != ProtoTCP && proto != ProtoUDP {
				return nil, fmt.Errorf("port %q: protocol must be tcp or udp", item)
			}
			from, to, err := parseRange(rng)
			if err != nil {
				return nil, fmt.Errorf("port %q: %v", item, err)
			}
			p = PortItem{Proto: proto, From: from, To: to}
		}
		prevProto = p.Proto
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

func parseRange(s string) (uint16, uint16, error) {
	a, b, isRange := strings.Cut(s, "-")
	from, err := parsePort(a)
	if err != nil {
		return 0, 0, err
	}
	to := from
	if isRange {
		if to, err = parsePort(b); err != nil {
			return 0, 0, err
		}
		if to < from {
			return 0, 0, fmt.Errorf("range %d-%d is empty", from, to)
		}
	}
	return from, to, nil
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 || strings.TrimLeft(s, "0123456789") != "" || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("%q is not a port number", s)
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q outside 1-65535", s)
	}
	return uint16(n), nil
}
