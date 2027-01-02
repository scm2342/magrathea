package netdoc

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"slices"

	"go.yaml.in/yaml/v3"
)

// Write returns the canonical form of d (plan 43 §3.2): version and network, then the object types of d in the order
// of Types; the keys of an object in the order of the schema, the named objects sorted by name, the lists of a set
// sorted, the durations with the largest exact unit, the texts as block scalars, LF line ends, no comments.
func Write(d *Document) ([]byte, error) {
	c := canonical(d)
	top := &yaml.Node{Kind: yaml.MappingNode}
	add := func(key string, v any) error {
		n := &yaml.Node{}
		if err := n.Encode(v); err != nil {
			return err
		}
		top.Content = append(top.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, n)
		return nil
	}
	addText := func(key, s string) {
		top.Content = append(top.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.LiteralStyle})
	}
	if err := add("version", c.Version); err != nil {
		return nil, err
	}
	if err := add("network", c.Network); err != nil {
		return nil, err
	}
	for _, t := range Types {
		var err error
		switch t {
		case TypePolicy:
			if c.Policy != nil {
				addText(t, *c.Policy)
			}
		case TypeIdentityRules:
			if c.IdentityRules != nil {
				addText(t, *c.IdentityRules)
			}
		case TypeGroups:
			if c.Groups != nil {
				err = add(t, c.Groups)
			}
		case TypeMemberships:
			if c.Memberships != nil {
				err = add(t, c.Memberships)
			}
		case TypeProfiles:
			if c.Profiles != nil {
				err = add(t, c.Profiles)
			}
		case TypeDNS:
			if c.DNS != nil {
				err = add(t, c.DNS)
			}
		case TypeRoutes:
			if c.Routes != nil {
				err = add(t, c.Routes)
			}
		case TypeExits:
			if c.Exits != nil {
				err = add(t, c.Exits)
			}
		case TypeSettings:
			if c.Settings != nil {
				err = add(t, c.Settings)
			}
		case TypeNodes:
			if c.Nodes != nil {
				err = add(t, c.Nodes)
			}
		case TypeIdps:
			if c.Idps != nil {
				err = add(t, c.Idps)
			}
		case TypeOptions:
			if c.Options != nil {
				err = add(t, c.Options)
			}
		case TypeK8sClusters:
			if c.K8sClusters != nil {
				err = add(t, c.K8sClusters)
			}
		case TypeWorkloads:
			if c.Workloads != nil {
				err = add(t, c.Workloads)
			}
		case TypeWireGuard:
			if c.WireGuard != nil {
				err = add(t, c.WireGuard)
			}
		case TypeServices:
			if c.Services != nil {
				err = add(t, c.Services)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{top}}); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Hash is the document hash: the SHA-256 of the canonical form (plan 43 §3.2; the comments of a file do not change it).
func Hash(d *Document) ([32]byte, error) {
	b, err := Write(d)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// canonical returns a copy of d with the lists of a set sorted and the empty optional parts removed.
func canonical(d *Document) *Document {
	c := *d
	sorted := func(l []string) []string {
		if l == nil {
			return nil
		}
		s := slices.Clone(l)
		slices.Sort(s)
		return s
	}
	if d.Memberships != nil {
		c.Memberships = map[string][]string{}
		for g, l := range d.Memberships {
			s := sorted(l)
			if s == nil {
				s = []string{}
			}
			c.Memberships[g] = s
		}
	}
	if d.Profiles != nil {
		c.Profiles = map[string]Profile{}
		for n, p := range d.Profiles {
			p.Groups, p.Flags = sorted(p.Groups), sorted(p.Flags)
			c.Profiles[n] = p
		}
	}
	if d.DNS != nil {
		r := slices.Clone(d.DNS.Records)
		if r == nil {
			r = []DNSRecord{}
		}
		slices.SortFunc(r, func(a, b DNSRecord) int {
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Value, b.Value))
		})
		c.DNS = &DNS{Records: r}
	}
	if d.Routes != nil {
		c.Routes = map[string]Route{}
		for n, r := range d.Routes {
			r.CIDRs = sorted(r.CIDRs)
			r.Gateways = slices.Clone(r.Gateways)
			slices.SortFunc(r.Gateways, func(a, b Gateway) int {
				return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.Node, b.Node))
			})
			c.Routes[n] = r
		}
	}
	if d.Exits != nil {
		e := Exits{Nodes: d.Exits.Nodes, Offers: slices.Clone(d.Exits.Offers)}
		for i := range e.Offers {
			e.Offers[i].ExitNodes = sorted(e.Offers[i].ExitNodes)
		}
		slices.SortFunc(e.Offers, func(a, b ExitOffer) int {
			return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.Group, b.Group))
		})
		c.Exits = &e
	}
	if d.Nodes != nil {
		c.Nodes = map[string]Node{}
		for n, x := range d.Nodes {
			x.Groups = sorted(x.Groups)
			c.Nodes[n] = x
		}
	}
	if d.Idps != nil {
		c.Idps = map[string]Idp{}
		for n, x := range d.Idps {
			if x.Settings != nil && *x.Settings == (IdpSettings{}) {
				x.Settings = nil
			}
			c.Idps[n] = x
		}
	}
	if d.K8sClusters != nil {
		set := func(l []string) []string { // an empty list is no list (omitempty)
			if len(l) == 0 {
				return nil
			}
			return sorted(l)
		}
		c.K8sClusters = map[string]K8sCluster{}
		for n, k := range d.K8sClusters {
			k.ZoneNames = set(k.ZoneNames)
			// The defaults are left out (the differ compares the canonical forms).
			for _, f := range []struct {
				v   *string
				def string
			}{{&k.Operator, DefaultK8sOperator},
				{&k.ProxyNamespace, DefaultK8sProxyNamespace}, {&k.NameTemplate, DefaultK8sNameTemplate},
				{&k.Publish, DefaultK8sPublish}, {&k.ProxyKeys, DefaultK8sProxyKeys}} {
				if *f.v == f.def {
					*f.v = ""
				}
			}
			if k.MaxServices == DefaultK8sMaxServices {
				k.MaxServices = 0
			}
			if k.GatewayAPI == DefaultK8sGatewayAPI {
				k.GatewayAPI = ""
			}
			if k.MaxNames == DefaultK8sMaxNames {
				k.MaxNames = 0
			}
			k.FreeLabels = set(k.FreeLabels)
			var ns map[string]K8sNamespace
			for name, x := range k.Namespaces {
				if ns == nil {
					ns = map[string]K8sNamespace{}
				}
				kind := x.Kind
				if kind == DefaultK8sNamespaceKind {
					kind = ""
				}
				ns[name] = K8sNamespace{Groups: set(x.Groups), ShortNames: set(x.ShortNames), Kind: kind,
					ZoneNames: set(x.ZoneNames), Wildcards: set(x.Wildcards), Identity: set(x.Identity),
					IdentityStrict: set(x.IdentityStrict)}
			}
			k.Namespaces = ns
			c.K8sClusters[n] = k
		}
	}
	if d.Workloads != nil {
		c.Workloads = map[string]WorkloadClass{}
		for n, w := range d.Workloads {
			if w.MaxInstances == DefaultWorkloadInstances {
				w.MaxInstances = 0
			}
			if w.TokenLifetime == DefaultWorkloadTokenLifetime {
				w.TokenLifetime = 0
			}
			c.Workloads[n] = w
		}
	}
	if d.WireGuard != nil {
		w := *d.WireGuard
		if w.Ranges != nil && *w.Ranges == (WireGuardRanges{}) {
			w.Ranges = nil
		}
		if w.PeersPerUser != nil && *w.PeersPerUser == DefaultWireGuardPeersPerUser {
			w.PeersPerUser = nil
		}
		if len(w.Bridges) == 0 {
			w.Bridges = nil
		}
		w.Offers = slices.Clone(w.Offers)
		for i := range w.Offers {
			o := &w.Offers[i]
			o.Bridges = sorted(o.Bridges)
			if o.Groups == DefaultWireGuardGroups {
				o.Groups = ""
			}
			if o.Approval == DefaultWireGuardApproval {
				o.Approval = ""
			}
		}
		slices.SortFunc(w.Offers, func(a, b WireGuardOffer) int {
			return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.Group, b.Group))
		})
		if len(w.Offers) == 0 {
			w.Offers = nil
		}
		c.WireGuard = &w
	}
	if d.Services != nil {
		c.Services = canonicalServices(d.Services, sorted)
	}
	return &c
}

// canonicalServices sorts the lists of the services type and leaves out its defaults.
func canonicalServices(s *Services, sorted func([]string) []string) *Services {
	set := func(l []string) []string { // an empty list is no list (omitempty)
		if len(l) == 0 {
			return nil
		}
		return sorted(l)
	}
	out := &Services{Gate: s.Gate}
	if out.Gate == DefaultServicesGate {
		out.Gate = ""
	}
	for n, x := range s.Services {
		if out.Services == nil {
			out.Services = map[string]Service{}
		}
		hosts := sorted(x.Hosts)
		if hosts == nil {
			hosts = []string{}
		}
		ports := slices.Clone(x.Ports)
		slices.Sort(ports)
		out.Services[n] = Service{Hosts: hosts, Ports: ports, Groups: set(x.Groups), ZoneNames: set(x.ZoneNames),
			Identity: x.Identity, IdentityStrict: x.IdentityStrict}
	}
	for _, o := range s.Offers {
		o.Groups, o.ZoneNames = set(o.Groups), set(o.ZoneNames)
		if o.Approval == DefaultServiceApproval {
			o.Approval = ""
		}
		out.Offers = append(out.Offers, o)
	}
	slices.SortFunc(out.Offers, func(a, b ServiceOffer) int {
		return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.Group, b.Group))
	})
	return out
}
