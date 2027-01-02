package netdoc

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// Parse reads a network document (plan 43 §3.2). It accepts comments and each order of the keys. It refuses a
// document that is too large or not UTF-8, an unknown or a duplicate key, anchors, aliases, explicit tags and merge
// keys, more than one YAML document, and a version that it does not know. It checks the structure, not the names:
// the plan checks them against the state.
func Parse(b []byte) (*Document, error) {
	if len(b) > MaxSize {
		return nil, fmt.Errorf("netdoc: the document has %d bytes (at most %d)", len(b), MaxSize)
	}
	if !utf8.Valid(b) {
		return nil, errors.New("netdoc: the document is not UTF-8")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("netdoc: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("netdoc: more than one YAML document")
	}
	if err := plain(&root); err != nil {
		return nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("netdoc: the document is not a mapping")
	}
	top := root.Content[0]
	d := &Document{}
	seen := map[string]bool{}
	for i := 0; i < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		seen[k.Value] = true
		var err error
		switch k.Value {
		case "version":
			if v.Tag != "!!int" {
				return nil, fmt.Errorf("netdoc: line %d: version is a number", v.Line)
			}
			err = v.Decode(&d.Version)
		case "network":
			d.Network, err = text(v, "network")
		case TypePolicy:
			var s string
			s, err = text(v, TypePolicy)
			d.Policy = &s
		case TypeIdentityRules:
			var s string
			s, err = text(v, TypeIdentityRules)
			d.IdentityRules = &s
		case TypeGroups:
			d.Groups = map[string]Group{}
			err = strict(v, &d.Groups)
		case TypeMemberships:
			d.Memberships = map[string][]string{}
			err = strict(v, &d.Memberships)
		case TypeProfiles:
			d.Profiles = map[string]Profile{}
			err = strict(v, &d.Profiles)
		case TypeDNS:
			d.DNS = &DNS{}
			err = strict(v, d.DNS)
		case TypeRoutes:
			d.Routes = map[string]Route{}
			err = strict(v, &d.Routes)
		case TypeExits:
			d.Exits = &Exits{}
			err = strict(v, d.Exits)
		case TypeSettings:
			d.Settings = &Settings{}
			err = strict(v, d.Settings)
		case TypeNodes:
			d.Nodes = map[string]Node{}
			err = strict(v, &d.Nodes)
		case TypeIdps:
			d.Idps = map[string]Idp{}
			err = strict(v, &d.Idps)
		case TypeOptions:
			d.Options = &Options{}
			err = strict(v, d.Options)
		case TypeK8sClusters:
			d.K8sClusters = map[string]K8sCluster{}
			err = strict(v, &d.K8sClusters)
		case TypeWorkloads:
			d.Workloads = map[string]WorkloadClass{}
			err = strict(v, &d.Workloads)
		case TypeWireGuard:
			d.WireGuard = &WireGuard{}
			err = strict(v, d.WireGuard)
		case TypeServices:
			d.Services = &Services{}
			err = strict(v, d.Services)
		default:
			return nil, fmt.Errorf("netdoc: line %d: unknown key %q (the object types: %s)", k.Line, k.Value,
				strings.Join(Types, ", "))
		}
		if err != nil {
			return nil, fmt.Errorf("netdoc: %s: %w", k.Value, err)
		}
	}
	switch {
	case !seen["version"]:
		return nil, errors.New("netdoc: no version")
	case d.Version != Version:
		return nil, fmt.Errorf("netdoc: version %d is not known (this release reads version %d)", d.Version, Version)
	case d.Network == "":
		return nil, errors.New("netdoc: no network name")
	}
	if err := d.check(); err != nil {
		return nil, fmt.Errorf("netdoc: %w", err)
	}
	return d, nil
}

// plain refuses anchors, aliases, explicit tags, merge keys and duplicate keys (plan 43 §3.2): the document means
// what it shows.
func plain(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode:
		return fmt.Errorf("netdoc: line %d: an alias (*%s); write the value", n.Line, n.Value)
	case n.Anchor != "":
		return fmt.Errorf("netdoc: line %d: an anchor (&%s)", n.Line, n.Anchor)
	case n.Style&yaml.TaggedStyle != 0:
		return fmt.Errorf("netdoc: line %d: an explicit tag (%s)", n.Line, n.Tag)
	case n.Tag == "!!merge":
		return fmt.Errorf("netdoc: line %d: a merge key (<<)", n.Line)
	}
	if n.Kind == yaml.MappingNode {
		keys := map[string]int{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode {
				return fmt.Errorf("netdoc: line %d: a key that is not a text", k.Line)
			}
			if l, ok := keys[k.Value]; ok {
				return fmt.Errorf("netdoc: line %d: the key %q again (first on line %d)", k.Line, k.Value, l)
			}
			keys[k.Value] = k.Line
		}
	}
	for _, c := range n.Content {
		if err := plain(c); err != nil {
			return err
		}
	}
	return nil
}

// text reads a text value.
func text(n *yaml.Node, what string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", fmt.Errorf("line %d: %s is a text", n.Line, what)
	}
	return n.Value, nil
}

// strict decodes n into v and refuses unknown keys (the decoder of a node has no option for it: the node is written
// again and read with KnownFields). An empty value (`groups:`) is an empty type.
func strict(n *yaml.Node, v any) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return nil
	}
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("near line %d: %w", n.Line, err)
	}
	return nil
}

// check checks the rules of the structure that YAML can not say.
func (d *Document) check() error {
	for g, logins := range d.Memberships {
		if dup := firstDuplicate(logins); dup != "" {
			return fmt.Errorf("memberships.%s: %s two times", g, dup)
		}
	}
	for name, r := range d.Routes {
		for _, g := range r.Gateways {
			if (g.Device == "") == (g.Node == "") {
				return fmt.Errorf("routes.%s: a gateway has exactly one of device and node", name)
			}
		}
	}
	if d.Exits != nil {
		for name, h := range d.Exits.Nodes {
			if (h.Device == "") == (h.Node == "") || h.Weight != 0 {
				return fmt.Errorf("exits.nodes.%s: exactly one of device and node (no weight)", name)
			}
		}
		for i, o := range d.Exits.Offers {
			if (o.Profile == "") == (o.Group == "") {
				return fmt.Errorf("exits.offers[%d]: exactly one of profile and group", i)
			}
		}
	}
	for name, idp := range d.Idps {
		for kind, c := range idp.Clients {
			if c.Secret != nil && c.Secret.Ref != SecretPath(name, kind) {
				return fmt.Errorf("idps.%s.clients.%s: the secret reference is %s (it has a fixed name: %s)", name, kind,
					c.Secret.Ref, SecretPath(name, kind))
			}
		}
	}
	for name, k := range d.K8sClusters {
		if k.Issuer == "" || k.JWKS == "" || k.Audience == "" || k.Profile == "" {
			return fmt.Errorf("k8sClusters.%s: a cluster needs issuer, jwks, audience and profile", name)
		}
		if dup := firstDuplicate(k.ZoneNames); dup != "" {
			return fmt.Errorf("k8sClusters.%s.zoneNames: %s two times", name, dup)
		}
		if dup := firstDuplicate(k.FreeLabels); dup != "" {
			return fmt.Errorf("k8sClusters.%s.freeLabels: %s two times", name, dup)
		}
		for ns, x := range k.Namespaces {
			if dup := cmp.Or(firstDuplicate(x.Groups), firstDuplicate(x.ShortNames), firstDuplicate(x.ZoneNames),
				firstDuplicate(x.Wildcards), firstDuplicate(x.Identity), firstDuplicate(x.IdentityStrict)); dup != "" {
				return fmt.Errorf("k8sClusters.%s.namespaces.%s: %s two times", name, ns, dup)
			}
		}
	}
	for name, w := range d.Workloads {
		if w.Profile == "" {
			return fmt.Errorf("workloadClasses.%s: a class needs the profile", name)
		}
		if k := w.Kubernetes; k != nil && (k.Cluster == "" || k.Namespace == "" || k.ServiceAccount == "" ||
			k.ServiceAccountUID == "") {
			return fmt.Errorf("workloadClasses.%s.kubernetes: cluster, namespace, serviceAccount and serviceAccountUid", name)
		}
		if w.TokenLifetime < 0 {
			return fmt.Errorf("workloadClasses.%s.tokenLifetime: a positive duration", name)
		}
	}
	if w := d.WireGuard; w != nil {
		if w.MaxLifetime < 0 {
			return errors.New("wireguard.maxLifetime: 0s (off) or a positive duration")
		}
		for name, b := range w.Bridges {
			if (b.Device == "") == (b.Node == "") || b.Endpoint == "" {
				return fmt.Errorf("wireguard.bridges.%s: exactly one of device and node, and an endpoint", name)
			}
		}
		for i, o := range w.Offers {
			if (o.Profile == "") == (o.Group == "") || len(o.Bridges) == 0 {
				return fmt.Errorf("wireguard.offers[%d]: exactly one of profile and group, and at least one bridge", i)
			}
			if dup := firstDuplicate(o.Bridges); dup != "" {
				return fmt.Errorf("wireguard.offers[%d].bridges: %s two times", i, dup)
			}
		}
	}
	return d.Services.check()
}

// check checks the services type (the state machine checks the names, the limits and the patterns).
func (s *Services) check() error {
	if s == nil {
		return nil
	}
	switch s.Gate {
	case "", "off", "profiles", "all":
	default:
		return fmt.Errorf("services.gate: %q (off, profiles or all)", s.Gate)
	}
	for name, x := range s.Services {
		if len(x.Ports) == 0 {
			return fmt.Errorf("services.services.%s: at least one port", name)
		}
		for i, p := range x.Ports {
			if p < 1 || p > 65535 || slices.Contains(x.Ports[:i], p) {
				return fmt.Errorf("services.services.%s.ports: %d (1 to 65535, each one time)", name, p)
			}
		}
		if dup := cmp.Or(firstDuplicate(x.Hosts), firstDuplicate(x.Groups), firstDuplicate(x.ZoneNames)); dup != "" {
			return fmt.Errorf("services.services.%s: %s two times", name, dup)
		}
	}
	for i, o := range s.Offers {
		where := fmt.Sprintf("services.offers[%d]", i)
		switch {
		case (o.Profile == "") == (o.Group == ""):
			return fmt.Errorf("%s: exactly one of profile and group", where)
		case o.Max < 1:
			return fmt.Errorf("%s: max is 1 or more", where)
		case o.Lifetime < 0:
			return fmt.Errorf("%s: lifetime 0s (no end) or a positive duration", where)
		case o.Approval != "" && o.Approval != "admin" && o.Approval != "none":
			return fmt.Errorf("%s: approval %q (admin or none)", where, o.Approval)
		case len(o.Groups) == 0 && !o.Own:
			return fmt.Errorf("%s: at least one group, or own", where)
		case o.Profile != "" && o.Own:
			return fmt.Errorf("%s: own is only for the offer of a group", where)
		case o.Group != "" && o.Lifetime == 0:
			return fmt.Errorf("%s: the offer of a group needs a lifetime", where)
		case o.Group != "" && len(o.ZoneNames) > 0:
			return fmt.Errorf("%s: zoneNames are only for the offer of a profile", where)
		}
		if dup := cmp.Or(firstDuplicate(o.Groups), firstDuplicate(o.ZoneNames)); dup != "" {
			return fmt.Errorf("%s: %s two times", where, dup)
		}
	}
	return nil
}

// SecretPath is the reference of the client secret of an IdP (plan 43 §3.4: the place gives the name).
func SecretPath(idp, kind string) string { return "idp/" + idp + "/" + kind }

func firstDuplicate(list []string) string {
	s := slices.Clone(list)
	slices.Sort(s)
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			return s[i]
		}
	}
	return ""
}
