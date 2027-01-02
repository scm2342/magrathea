package netdoc

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The kinds of objects that a Resolver knows.
const (
	KindGroup   = "group"
	KindProfile = "profile"
	KindUser    = "user" // by login
	KindDevice  = "device"
	KindNode    = "node"
	KindIdp     = "idp"
	KindExit    = "exit"
	KindRoute   = "route"
	KindDNS     = "dns" // by DNSKey
	KindK8s     = "k8s cluster"
	KindBridge  = "WireGuard bridge"
	KindService = "service" // a service of an admin (plan 61)
	KindClass   = "workload class"
)

// Resolver gives the IDs of the existing objects of the state, new IDs, and the devices that are members of a group
// (a document has only users: the devices stay, plan 43 §2.2). The server node implements it on its state.
type Resolver interface {
	ID(kind, name string) (string, bool)
	NewID(kind string) (string, error)
	DeviceMembers(groupID string) []string
}

// DNSKey identifies a DNS record (name, type and value, plan 43 §2.2).
func DNSKey(r DNSRecord) string { return r.Name + " " + r.Type + " " + r.Value }

// Plan is the difference between the current state (its export) and a document: the operations in the order of
// plan 43 §4.3, one line for each change, the number of deletions (§5.1) and the warnings.
type Plan struct {
	Operations []*raftv1.Operation
	Lines      []string
	Deletions  int
	Warnings   []string
}

// Diff computes the operations that make the state cur (the export of the current revision, with all types) into the
// document doc. A type that doc does not have gets no operation. A name that the state does not have (a user, a
// device, a server node) is an error.
func Diff(cur, doc *Document, r Resolver, opts ...Option) (*Plan, error) {
	if doc.Network != cur.Network {
		return nil, fmt.Errorf("the document is for the network %q, not %q", doc.Network, cur.Network)
	}
	d := &differ{cur: canonical(cur), doc: canonical(doc), r: r, p: &Plan{}, newIDs: map[string]string{},
		secrets: map[string]bool{}}
	for _, o := range opts {
		o(d)
	}
	var del []func() error
	for _, step := range []func() (func() error, error){d.groups, d.profiles, d.idps, d.memberships, d.routes, d.exits,
		d.dns, d.settings, d.nodes, d.k8sClusters, d.workloads, d.wireGuard, d.services, d.options,
		d.texts} {
		later, err := step()
		if err != nil {
			return nil, err
		}
		if later != nil {
			del = append(del, later)
		}
	}
	// The deletions last, in the reverse order: the offers and the exit nodes before the groups that they name.
	for i := len(del) - 1; i >= 0; i-- {
		if err := del[i](); err != nil {
			return nil, err
		}
	}
	return d.p, nil
}

type differ struct {
	cur, doc *Document
	r        Resolver
	p        *Plan
	newIDs   map[string]string // kind + " " + name → the ID of an object that this plan makes
	secrets  map[string]bool   // the secret references that the client gives (a new value)
}

// Option is an option of Diff.
type Option func(*differ)

// WithSecrets: the client gives a new value for these secret references (plan 43 §3.4, -secret): the PutIdp of the
// plan has neither keep_sealed nor a sealed value for them, and the client seals the value before the signature.
func WithSecrets(refs ...string) Option {
	return func(d *differ) {
		for _, r := range refs {
			d.secrets[r] = true
		}
	}
}

func (d *differ) add(op *raftv1.Operation, line string) {
	d.p.Operations = append(d.p.Operations, op)
	d.p.Lines = append(d.p.Lines, line)
}

func (d *differ) remove(op *raftv1.Operation, line string) {
	d.add(op, line)
	d.p.Deletions++
}

// id is the ID of an object: an existing one, or one that this plan makes. Without it, the name is not known.
func (d *differ) id(kind, name string) (string, error) {
	if id, ok := d.newIDs[kind+" "+name]; ok {
		return id, nil
	}
	if id, ok := d.r.ID(kind, name); ok {
		return id, nil
	}
	return "", fmt.Errorf("no %s %q", kind, name)
}

// idOrNew is the ID of an existing object, or a new ID that later operations of the plan use too.
func (d *differ) idOrNew(kind, name string) (string, bool, error) {
	if id, err := d.id(kind, name); err == nil {
		return id, false, nil
	}
	id, err := d.r.NewID(kind)
	if err != nil {
		return "", false, err
	}
	d.newIDs[kind+" "+name] = id
	return id, true, nil
}

func (d *differ) ids(kind string, names []string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, n := range names {
		id, err := d.id(kind, n)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func op(o any) *raftv1.Operation {
	switch v := o.(type) {
	case *raftv1.CreateGroup:
		return &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: v}}
	case *raftv1.SetGroupDescription:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupDescription{SetGroupDescription: v}}
	case *raftv1.SetGroupIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupIdp{SetGroupIdp: v}}
	case *raftv1.DeleteGroup:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteGroup{DeleteGroup: v}}
	case *raftv1.SetGroupMembers:
		return &raftv1.Operation{Op: &raftv1.Operation_SetGroupMembers{SetGroupMembers: v}}
	case *raftv1.PutProfile:
		return &raftv1.Operation{Op: &raftv1.Operation_PutProfile{PutProfile: v}}
	case *raftv1.SetIdleLimit:
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdleLimit{SetIdleLimit: v}}
	case *raftv1.PutIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_PutIdp{PutIdp: v}}
	case *raftv1.RemoveIdp:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveIdp{RemoveIdp: v}}
	case *raftv1.PutRoute:
		return &raftv1.Operation{Op: &raftv1.Operation_PutRoute{PutRoute: v}}
	case *raftv1.DeleteRoute:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteRoute{DeleteRoute: v}}
	case *raftv1.PutExitNode:
		return &raftv1.Operation{Op: &raftv1.Operation_PutExitNode{PutExitNode: v}}
	case *raftv1.DeleteExitNode:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteExitNode{DeleteExitNode: v}}
	case *raftv1.SetExitOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_SetExitOffer{SetExitOffer: v}}
	case *raftv1.PutDNSRecord:
		return &raftv1.Operation{Op: &raftv1.Operation_PutDnsRecord{PutDnsRecord: v}}
	case *raftv1.DeleteDNSRecord:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteDnsRecord{DeleteDnsRecord: v}}
	case *raftv1.SetSetting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetSetting{SetSetting: v}}
	case *raftv1.SetNodeGroups:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeGroups{SetNodeGroups: v}}
	case *raftv1.SetNodeStrictOutbound:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeStrictOutbound{SetNodeStrictOutbound: v}}
	case *raftv1.SetNodeRelay:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: v}}
	case *raftv1.SetTelemetryExport:
		return &raftv1.Operation{Op: &raftv1.Operation_SetTelemetryExport{SetTelemetryExport: v}}
	case *raftv1.SetAuditRetention:
		return &raftv1.Operation{Op: &raftv1.Operation_SetAuditRetention{SetAuditRetention: v}}
	case *raftv1.SetDebugAllowed:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDebugAllowed{SetDebugAllowed: v}}
	case *raftv1.SetPresence:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPresence{SetPresence: v}}
	case *raftv1.SetPathReports:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPathReports{SetPathReports: v}}
	case *raftv1.SetRequestAccess:
		return &raftv1.Operation{Op: &raftv1.Operation_SetRequestAccess{SetRequestAccess: v}}
	case *raftv1.SetUnmanagedClients:
		return &raftv1.Operation{Op: &raftv1.Operation_SetUnmanagedClients{SetUnmanagedClients: v}}
	case *raftv1.SetDeviceLimit:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLimit{SetDeviceLimit: v}}
	case *raftv1.SetNetworkIdle:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNetworkIdle{SetNetworkIdle: v}}
	case *raftv1.SetDeviceLifecycle:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceLifecycle{SetDeviceLifecycle: v}}
	case *raftv1.SetNodeRouting:
		return &raftv1.Operation{Op: &raftv1.Operation_SetNodeRouting{SetNodeRouting: v}}
	case *raftv1.SetPolicy:
		return &raftv1.Operation{Op: &raftv1.Operation_SetPolicy{SetPolicy: v}}
	case *raftv1.SetIdentityRules:
		return &raftv1.Operation{Op: &raftv1.Operation_SetIdentityRules{SetIdentityRules: v}}
	case *raftv1.PutK8SCluster:
		return &raftv1.Operation{Op: &raftv1.Operation_PutK8SCluster{PutK8SCluster: v}}
	case *raftv1.RemoveK8SCluster:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveK8SCluster{RemoveK8SCluster: v}}
	case *raftv1.PutWorkloadClass:
		return &raftv1.Operation{Op: &raftv1.Operation_PutWorkloadClass{PutWorkloadClass: v}}
	case *raftv1.RemoveWorkloadClass:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveWorkloadClass{RemoveWorkloadClass: v}}
	case *raftv1.SetWireGuardRanges:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardRanges{SetWireGuardRanges: v}}
	case *raftv1.SetWireGuardGate:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardGate{SetWireGuardGate: v}}
	case *raftv1.PutWireGuardBridge:
		return &raftv1.Operation{Op: &raftv1.Operation_PutWireGuardBridge{PutWireGuardBridge: v}}
	case *raftv1.DeleteWireGuardBridge:
		return &raftv1.Operation{Op: &raftv1.Operation_DeleteWireGuardBridge{DeleteWireGuardBridge: v}}
	case *raftv1.SetWireGuardOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_SetWireGuardOffer{SetWireGuardOffer: v}}
	case *raftv1.SetDeviceServices:
		return &raftv1.Operation{Op: &raftv1.Operation_SetDeviceServices{SetDeviceServices: v}}
	case *raftv1.PutService:
		return &raftv1.Operation{Op: &raftv1.Operation_PutService{PutService: v}}
	case *raftv1.RemoveService:
		return &raftv1.Operation{Op: &raftv1.Operation_RemoveService{RemoveService: v}}
	case *raftv1.PutServiceOffer:
		return &raftv1.Operation{Op: &raftv1.Operation_PutServiceOffer{PutServiceOffer: v}}
	}
	panic(fmt.Sprintf("netdoc: no operation for %T", o))
}

func names[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (d *differ) groups() (func() error, error) {
	if d.doc.Groups == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Groups) {
		g := d.doc.Groups[n]
		old, exists := d.cur.Groups[n]
		id, isNew, err := d.idOrNew(KindGroup, n)
		if err != nil {
			return nil, err
		}
		switch {
		case !exists || isNew:
			d.add(op(&raftv1.CreateGroup{Id: id, Name: n, Description: g.Description}), "+ group "+n)
		case old.Description != g.Description:
			d.add(op(&raftv1.SetGroupDescription{GroupId: id, Description: g.Description}), "~ group "+n+": description")
		}
		if g.Idp != old.Idp || g.IdpValue != old.IdpValue || g.IdpApprove != old.IdpApprove {
			idp := ""
			if g.Idp != "" {
				// The IdP can be new in this plan: its PutIdp comes later, so the plan makes its ID now.
				if idp, _, err = d.idOrNew(KindIdp, g.Idp); err != nil {
					return nil, err
				}
			}
			d.add(op(&raftv1.SetGroupIdp{GroupId: id, IdpId: idp, IdpValue: g.IdpValue, Approve: g.IdpApprove}),
				"~ group "+n+": the IdP mapping")
		}
		if !reflect.DeepEqual(g.Idle, old.Idle) || !reflect.DeepEqual(g.Confirm, old.Confirm) {
			d.add(op(&raftv1.SetIdleLimit{SubjectId: id, IdleMs: ms(g.Idle, -1), ConfirmMs: ms(g.Confirm, -1)}),
				"~ group "+n+": the idle limits")
		}
	}
	return func() error {
		for _, n := range names(d.cur.Groups) {
			if _, ok := d.doc.Groups[n]; ok {
				continue
			}
			id, err := d.id(KindGroup, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.DeleteGroup{GroupId: id}), "- group "+n)
		}
		return nil
	}, nil
}

func (d *differ) memberships() (func() error, error) {
	if d.doc.Memberships == nil {
		return nil, nil
	}
	groups := d.cur.Groups
	if d.doc.Groups != nil {
		groups = d.doc.Groups
	}
	for _, n := range names(groups) {
		if groups[n].Idp != "" {
			if _, ok := d.doc.Memberships[n]; ok {
				return nil, fmt.Errorf("memberships.%s: the IdP %s gives the members of this group", n, groups[n].Idp)
			}
			continue
		}
		want, old := d.doc.Memberships[n], d.cur.Memberships[n]
		if want == nil {
			want = []string{}
		}
		if slices.Equal(want, old) {
			continue
		}
		gid, err := d.id(KindGroup, n)
		if err != nil {
			return nil, err
		}
		users, err := d.ids(KindUser, want)
		if err != nil {
			return nil, fmt.Errorf("memberships.%s: %w", n, err)
		}
		for _, u := range old {
			if !slices.Contains(want, u) {
				d.p.Deletions++
			}
		}
		d.add(op(&raftv1.SetGroupMembers{GroupId: gid, UserIds: users, DeviceIds: d.r.DeviceMembers(gid)}),
			fmt.Sprintf("~ memberships %s: %s", n, strings.Join(want, ", ")))
	}
	for _, n := range names(d.doc.Memberships) {
		if _, ok := groups[n]; !ok {
			return nil, fmt.Errorf("memberships.%s: no group %q", n, n)
		}
	}
	return nil, nil
}

func ms(v *Duration, none int64) int64 {
	if v == nil {
		return none
	}
	return int64(*v)
}

func (d *differ) profiles() (func() error, error) {
	if d.doc.Profiles == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Profiles) {
		p := d.doc.Profiles[n]
		old, exists := d.cur.Profiles[n]
		id, _, err := d.idOrNew(KindProfile, n)
		if err != nil {
			return nil, err
		}
		base, oldBase := p, old
		base.Idle, base.Confirm, oldBase.Idle, oldBase.Confirm = nil, nil, nil, nil
		if !exists || !reflect.DeepEqual(base, oldBase) {
			groups, err := d.ids(KindGroup, p.Groups)
			if err != nil {
				return nil, fmt.Errorf("profiles.%s: %w", n, err)
			}
			line := "~ profile " + n
			if !exists {
				line = "+ profile " + n
			}
			d.add(op(&raftv1.PutProfile{Id: id, Name: n, OutageBudgetMs: int64(p.OutageBudget),
				BootstrapLifetimeMs: int64(p.BootstrapLifetime), ApprovalMode: p.ApprovalMode, GroupIds: groups,
				Flags: p.Flags, KeyRotationMs: int64(p.KeyRotation), MaxReplicaStalenessMs: int64(p.MaxReplicaStaleness),
				StrictOutbound: p.StrictOutbound, EnrollWithoutQuorum: p.EnrollWithoutQuorum,
				DebugPermitted: p.DebugPermitted}), line)
		}
		if !reflect.DeepEqual(p.Idle, old.Idle) || !reflect.DeepEqual(p.Confirm, old.Confirm) {
			d.add(op(&raftv1.SetIdleLimit{SubjectId: id, IdleMs: ms(p.Idle, -1), ConfirmMs: ms(p.Confirm, -1)}),
				"~ profile "+n+": the idle limits")
		}
	}
	for _, n := range names(d.cur.Profiles) {
		if _, ok := d.doc.Profiles[n]; !ok {
			d.p.Warnings = append(d.p.Warnings, "the profile "+n+" is not in the document: it stays (a profile has no deletion)")
		}
	}
	return nil, nil
}

func (d *differ) idps() (func() error, error) {
	if d.doc.Idps == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Idps) {
		x := d.doc.Idps[n]
		old, exists := d.cur.Idps[n]
		newSecret := false
		for kind, c := range x.Clients {
			newSecret = newSecret || (c.Secret != nil && d.secrets[SecretPath(n, kind)])
		}
		if exists && reflect.DeepEqual(x, old) && !newSecret {
			continue
		}
		id, _, err := d.idOrNew(KindIdp, n)
		if err != nil {
			return nil, err
		}
		o := &raftv1.PutIdp{Id: id, Name: n, Issuer: x.Issuer, KeyClaim: or(x.KeyClaim, DefaultKeyClaim),
			LoginClaim: or(x.LoginClaim, DefaultLoginClaim), Coupling: or(x.Coupling, DefaultCoupling),
			InsecureHttp: x.InsecureHTTP}
		for _, kind := range names(x.Clients) {
			c := x.Clients[kind]
			cl := &raftv1.IdpClient{Kind: kind, ClientId: c.ID, Auth: c.Auth}
			// A reference keeps the current secret; with a new value of the client (-secret), the client seals it.
			if c.Secret != nil && !d.secrets[c.Secret.Ref] {
				if oc, ok := old.Clients[kind]; !ok || oc.Secret == nil {
					return nil, fmt.Errorf("idps.%s.clients.%s: no secret to keep: give it with -secret %s=<file>", n,
						kind, c.Secret.Ref)
				}
				cl.KeepSealed = true
			}
			o.Clients = append(o.Clients, cl)
		}
		if s := x.Settings; s != nil {
			o.Settings = &raftv1.IdpSettings{RefreshIntervalMs: int64(s.RefreshInterval),
				BrowserMaxAgeMs: int64(s.BrowserMaxAge), AuthMaxAgeMs: int64(s.AuthMaxAge),
				UnreachableGraceMs: int64(s.UnreachableGrace), UnreachableResume: s.UnreachableResume,
				MassRefusalPercent: s.MassRefusalPercent, MassRefusalMin: s.MassRefusalMin, LogoutEffect: s.LogoutEffect,
				MaxIdpGroups: s.MaxIdpGroups, ScimMassPercent: s.ScimMassPercent, ScimMassMin: s.ScimMassMin,
				ScimMassWindowMs: int64(s.ScimMassWindow)}
		}
		line := "~ idp " + n
		if !exists {
			line = "+ idp " + n
		}
		d.add(op(o), line)
	}
	return func() error {
		for _, n := range names(d.cur.Idps) {
			if _, ok := d.doc.Idps[n]; ok {
				continue
			}
			id, err := d.id(KindIdp, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.RemoveIdp{Id: id}), "- idp "+n)
		}
		return nil
	}, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// host is the device or the server node of a gateway or an exit node.
func (d *differ) host(g Gateway) (device, node string, err error) {
	if g.Device != "" {
		device, err = d.id(KindDevice, g.Device)
		return
	}
	node, err = d.id(KindNode, g.Node)
	return
}

func (d *differ) routes() (func() error, error) {
	if d.doc.Routes == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Routes) {
		x := d.doc.Routes[n]
		old, exists := d.cur.Routes[n]
		if exists && reflect.DeepEqual(x, old) {
			continue
		}
		id, _, err := d.idOrNew(KindRoute, n)
		if err != nil {
			return nil, err
		}
		o := &raftv1.PutRoute{Id: id, Name: n, Cidrs: x.CIDRs, Routed: x.Routed, SiteConnections: x.SiteConnections}
		for _, g := range x.Gateways {
			dev, node, err := d.host(g)
			if err != nil {
				return nil, fmt.Errorf("routes.%s: %w", n, err)
			}
			o.Gateways = append(o.Gateways, &raftv1.RouteGateway{DeviceId: dev, NodeId: node, Weight: max(g.Weight, 1)})
		}
		line := "~ route " + n
		if !exists {
			line = "+ route " + n
		}
		d.add(op(o), line)
	}
	return func() error {
		for _, n := range names(d.cur.Routes) {
			if _, ok := d.doc.Routes[n]; ok {
				continue
			}
			id, err := d.id(KindRoute, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.DeleteRoute{Id: id}), "- route "+n)
		}
		return nil
	}, nil
}

func offerKey(o ExitOffer) string {
	if o.Profile != "" {
		return "profile " + o.Profile
	}
	return "group " + o.Group
}

func (d *differ) offerTarget(o ExitOffer) (kind, id string, err error) {
	if o.Profile != "" {
		id, err = d.id(KindProfile, o.Profile)
		return "profile", id, err
	}
	id, err = d.id(KindGroup, o.Group)
	return "group", id, err
}

func (d *differ) exits() (func() error, error) {
	if d.doc.Exits == nil {
		return nil, nil
	}
	cur := d.cur.Exits
	if cur == nil {
		cur = &Exits{}
	}
	for _, n := range names(d.doc.Exits.Nodes) {
		h := d.doc.Exits.Nodes[n]
		old, exists := cur.Nodes[n]
		if exists && old == h {
			continue
		}
		id, _, err := d.idOrNew(KindExit, n)
		if err != nil {
			return nil, err
		}
		dev, node, err := d.host(h)
		if err != nil {
			return nil, fmt.Errorf("exits.nodes.%s: %w", n, err)
		}
		d.add(op(&raftv1.PutExitNode{Id: id, Name: n, DeviceId: dev, NodeId: node}), "+ exit node "+n)
	}
	curOffers := map[string]ExitOffer{}
	for _, o := range cur.Offers {
		curOffers[offerKey(o)] = o
	}
	docOffers := map[string]bool{}
	for _, o := range d.doc.Exits.Offers {
		k := offerKey(o)
		if docOffers[k] {
			return nil, fmt.Errorf("exits.offers: two offers of the %s", k)
		}
		docOffers[k] = true
		if old, ok := curOffers[k]; ok && reflect.DeepEqual(old, o) {
			continue
		}
		kind, target, err := d.offerTarget(o)
		if err != nil {
			return nil, fmt.Errorf("exits.offers: %w", err)
		}
		exits, err := d.ids(KindExit, o.ExitNodes)
		if err != nil {
			return nil, fmt.Errorf("exits.offers (%s): %w", k, err)
		}
		d.add(op(&raftv1.SetExitOffer{TargetKind: kind, TargetId: target, Mode: o.Mode, ExitNodeIds: exits,
			KillSwitch: or(o.KillSwitch, "default"), BlockLocalNetwork: o.BlockLocalNetwork, Priority: o.Priority}),
			"~ exit offer of the "+k)
	}
	return func() error {
		for _, k := range names(curOffers) {
			if docOffers[k] {
				continue
			}
			kind, target, err := d.offerTarget(curOffers[k])
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.SetExitOffer{TargetKind: kind, TargetId: target, Clear: true}), "- exit offer of the "+k)
		}
		for _, n := range names(cur.Nodes) {
			if _, ok := d.doc.Exits.Nodes[n]; ok {
				continue
			}
			id, err := d.id(KindExit, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.DeleteExitNode{Id: id}), "- exit node "+n)
		}
		return nil
	}, nil
}

func (d *differ) dns() (func() error, error) {
	if d.doc.DNS == nil {
		return nil, nil
	}
	cur := map[string]DNSRecord{}
	if d.cur.DNS != nil {
		for _, x := range d.cur.DNS.Records {
			cur[DNSKey(x)] = x
		}
	}
	want := map[string]bool{}
	for _, x := range d.doc.DNS.Records {
		k := DNSKey(x)
		if want[k] {
			return nil, fmt.Errorf("dns.records: %s two times", k)
		}
		want[k] = true
		old, exists := cur[k]
		if exists && old == x {
			continue
		}
		id, _, err := d.idOrNew(KindDNS, k)
		if err != nil {
			return nil, err
		}
		line := "~ dns " + k
		if !exists {
			line = "+ dns " + k
		}
		d.add(op(&raftv1.PutDNSRecord{Id: id, Name: x.Name, Type: x.Type, Value: x.Value, TtlS: x.TTL}), line)
	}
	return func() error {
		for _, k := range names(cur) {
			if want[k] {
				continue
			}
			id, err := d.id(KindDNS, k)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.DeleteDNSRecord{Id: id}), "- dns "+k)
		}
		return nil
	}, nil
}

// settingEntry is one setting in a layer.
type settingEntry struct {
	layer, target, key string // target: the name of the profile or the group
	s                  Setting
}

func flatten(s *Settings) map[string]settingEntry {
	out := map[string]settingEntry{}
	if s == nil {
		return out
	}
	for k, v := range s.Network {
		out["network  "+k] = settingEntry{"network", "", k, v}
	}
	for t, m := range s.Profiles {
		for k, v := range m {
			out["profile "+t+" "+k] = settingEntry{"profile", t, k, v}
		}
	}
	for t, m := range s.Groups {
		for k, v := range m {
			out["group "+t+" "+k] = settingEntry{"group", t, k, v}
		}
	}
	return out
}

func (d *differ) settingTarget(e settingEntry) (string, error) {
	switch e.layer {
	case "profile":
		return d.id(KindProfile, e.target)
	case "group":
		return d.id(KindGroup, e.target)
	}
	return "", nil
}

func (d *differ) settings() (func() error, error) {
	if d.doc.Settings == nil {
		return nil, nil
	}
	cur, want := flatten(d.cur.Settings), flatten(d.doc.Settings)
	for _, k := range names(want) {
		e := want[k]
		if old, ok := cur[k]; ok && old.s == e.s {
			continue
		}
		target, err := d.settingTarget(e)
		if err != nil {
			return nil, fmt.Errorf("settings (%s): %w", k, err)
		}
		d.add(op(&raftv1.SetSetting{Layer: e.layer, TargetId: target, Key: e.key, Value: e.s.Value, Rule: e.s.Rule,
			Priority: e.s.Priority}), "~ setting "+strings.Join(strings.Fields(k), " "))
	}
	return func() error {
		for _, k := range names(cur) {
			if _, ok := want[k]; ok {
				continue
			}
			e := cur[k]
			target, err := d.settingTarget(e)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.SetSetting{Layer: e.layer, TargetId: target, Key: e.key}),
				"- setting "+strings.Join(strings.Fields(k), " "))
		}
		return nil
	}, nil
}

func (d *differ) nodes() (func() error, error) {
	if d.doc.Nodes == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Nodes) {
		x := d.doc.Nodes[n]
		old, exists := d.cur.Nodes[n]
		if !exists {
			return nil, fmt.Errorf("nodes.%s: no active server node %q (the document does not add server nodes)", n, n)
		}
		id, err := d.id(KindNode, n)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(x.Groups, old.Groups) {
			groups, err := d.ids(KindGroup, x.Groups)
			if err != nil {
				return nil, fmt.Errorf("nodes.%s: %w", n, err)
			}
			d.add(op(&raftv1.SetNodeGroups{NodeId: id, GroupIds: groups}), "~ node "+n+": groups")
		}
		if x.StrictOutbound != old.StrictOutbound {
			d.add(op(&raftv1.SetNodeStrictOutbound{NodeId: id, Strict: x.StrictOutbound}), "~ node "+n+": strictOutbound")
		}
		if x.Relay != old.Relay {
			d.add(op(&raftv1.SetNodeRelay{NodeId: id, Relay: x.Relay}), "~ node "+n+": relay")
		}
	}
	for _, n := range names(d.cur.Nodes) {
		if _, ok := d.doc.Nodes[n]; !ok {
			d.p.Warnings = append(d.p.Warnings, "the server node "+n+" is not in the document: its settings stay")
		}
	}
	return nil, nil
}

// k8sClusters are the Kubernetes clusters (after the profiles and the groups that they name). The removal of a
// cluster revokes the devices of its Services.
func (d *differ) k8sClusters() (func() error, error) {
	if d.doc.K8sClusters == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.K8sClusters) {
		x := d.doc.K8sClusters[n]
		old, exists := d.cur.K8sClusters[n]
		if exists && reflect.DeepEqual(x, old) {
			continue
		}
		if exists && x.Profile != old.Profile {
			return nil, fmt.Errorf("k8sClusters.%s: the profile of a cluster does not change (%s)", n, old.Profile)
		}
		id, _, err := d.idOrNew(KindK8s, n)
		if err != nil {
			return nil, err
		}
		prof, err := d.id(KindProfile, x.Profile)
		if err != nil {
			return nil, fmt.Errorf("k8sClusters.%s: %w", n, err)
		}
		max := x.MaxServices
		if max == 0 {
			max = DefaultK8sMaxServices
		}
		o := &raftv1.PutK8SCluster{Id: id, Name: n, Issuer: x.Issuer, Jwks: []byte(x.JWKS), Audience: x.Audience,
			Operator: or(x.Operator, DefaultK8sOperator), ProxyNamespace: or(x.ProxyNamespace, DefaultK8sProxyNamespace),
			ProfileId: prof, NameTemplate: or(x.NameTemplate, DefaultK8sNameTemplate), ZoneNames: x.ZoneNames,
			MaxServices: max, Publish: or(x.Publish, DefaultK8sPublish), ProxyKeys: or(x.ProxyKeys, DefaultK8sProxyKeys),
			GatewayApi: x.GatewayAPI, MaxNames: x.MaxNames, FreeLabels: x.FreeLabels}
		for _, ns := range names(x.Namespaces) {
			groups, err := d.ids(KindGroup, x.Namespaces[ns].Groups)
			if err != nil {
				return nil, fmt.Errorf("k8sClusters.%s.namespaces.%s: %w", n, ns, err)
			}
			slices.Sort(groups) // the state wants the IDs sorted
			o.Namespaces = append(o.Namespaces, &raftv1.K8SNamespace{Namespace: ns, GroupIds: groups,
				ShortNames: x.Namespaces[ns].ShortNames, Kind: x.Namespaces[ns].Kind, ZoneNames: x.Namespaces[ns].ZoneNames,
				Wildcards: x.Namespaces[ns].Wildcards, Identity: x.Namespaces[ns].Identity,
				IdentityStrict: x.Namespaces[ns].IdentityStrict})
		}
		line := "~ k8s cluster " + n
		if !exists {
			line = "+ k8s cluster " + n
		}
		d.add(op(o), line)
	}
	return func() error {
		for _, n := range names(d.cur.K8sClusters) {
			if _, ok := d.doc.K8sClusters[n]; ok {
				continue
			}
			id, err := d.id(KindK8s, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.RemoveK8SCluster{ClusterId: id}), "- k8s cluster "+n+" (it revokes the devices of its Services)")
		}
		return nil
	}, nil
}

// workloads are the workload classes (after the profiles and the clusters that they name; plan 73 §12). The removal
// of a class revokes its instances; it comes before the removal of a cluster that it names.
func (d *differ) workloads() (func() error, error) {
	if d.doc.Workloads == nil {
		return nil, nil
	}
	for _, n := range names(d.doc.Workloads) {
		x := d.doc.Workloads[n]
		old, exists := d.cur.Workloads[n]
		if exists && reflect.DeepEqual(x, old) {
			continue
		}
		if exists && x.Profile != old.Profile {
			return nil, fmt.Errorf("workloadClasses.%s: the profile of a class does not change (%s)", n, old.Profile)
		}
		id, _, err := d.idOrNew(KindClass, n)
		if err != nil {
			return nil, err
		}
		prof, err := d.id(KindProfile, x.Profile)
		if err != nil {
			return nil, fmt.Errorf("workloadClasses.%s: %w", n, err)
		}
		o := &raftv1.PutWorkloadClass{Id: id, Name: n, ProfileId: prof, MaxInstances: x.MaxInstances,
			TokenLifetimeMs: int64(x.TokenLifetime), Identity: x.Identity, IdentityStrict: x.IdentityStrict}
		if o.MaxInstances == 0 {
			o.MaxInstances = DefaultWorkloadInstances
		}
		if k := x.Kubernetes; k != nil {
			if o.K8SClusterId, err = d.id(KindK8s, k.Cluster); err != nil {
				return nil, fmt.Errorf("workloadClasses.%s.kubernetes: %w", n, err)
			}
			o.K8SNamespace, o.K8SServiceAccount, o.K8SServiceAccountUid = k.Namespace, k.ServiceAccount,
				k.ServiceAccountUID
		}
		line := "~ workload class " + n
		if !exists {
			line = "+ workload class " + n
		}
		d.add(op(o), line)
	}
	return func() error {
		for _, n := range names(d.cur.Workloads) {
			if _, ok := d.doc.Workloads[n]; ok {
				continue
			}
			id, err := d.id(KindClass, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.RemoveWorkloadClass{ClassId: id}), "- workload class "+n+" (it revokes its instances)")
		}
		return nil
	}, nil
}

func (d *differ) options() (func() error, error) {
	o, c := d.doc.Options, d.cur.Options
	if o == nil {
		return nil, nil
	}
	if c == nil {
		c = &Options{}
	}
	changed := func(a, b any) bool { return !reflect.ValueOf(a).IsNil() && !reflect.DeepEqual(a, b) }
	if changed(o.OtlpEndpoint, c.OtlpEndpoint) {
		d.add(op(&raftv1.SetTelemetryExport{OtlpEndpoint: *o.OtlpEndpoint}), "~ option otlpEndpoint")
	}
	if changed(o.AuditRetention, c.AuditRetention) {
		d.add(op(&raftv1.SetAuditRetention{RetentionMs: int64(*o.AuditRetention)}), "~ option auditRetention")
	}
	if changed(o.DebugAllowed, c.DebugAllowed) {
		d.add(op(&raftv1.SetDebugAllowed{Allowed: *o.DebugAllowed}), "~ option debugAllowed")
	}
	if changed(o.Presence, c.Presence) {
		d.add(op(&raftv1.SetPresence{On: *o.Presence}), "~ option presence")
	}
	if changed(o.PathReports, c.PathReports) {
		d.add(op(&raftv1.SetPathReports{On: o.PathReports.Enabled, HistoryMs: int64(o.PathReports.History)}),
			"~ option pathReports")
	}
	if changed(o.RequestAccess, c.RequestAccess) {
		d.add(op(&raftv1.SetRequestAccess{On: *o.RequestAccess}), "~ option requestAccess")
	}
	if changed(o.UnmanagedMaxLifetime, c.UnmanagedMaxLifetime) {
		d.add(op(&raftv1.SetUnmanagedClients{MaxLifetimeMs: int64(*o.UnmanagedMaxLifetime)}),
			"~ option unmanagedMaxLifetime")
	}
	if changed(o.Idle, c.Idle) {
		d.add(op(&raftv1.SetNetworkIdle{IdleUserMs: int64(o.Idle.User), IdleServiceMs: int64(o.Idle.Service),
			ConfirmUserMs: int64(o.Idle.ConfirmUser), ConfirmServiceMs: int64(o.Idle.ConfirmService)}), "~ option idle")
	}
	if changed(o.Lifecycle, c.Lifecycle) {
		d.add(op(&raftv1.SetDeviceLifecycle{RestrictedMs: int64(o.Lifecycle.Restricted),
			PendingExpiryMs: int64(o.Lifecycle.PendingExpiry), RestrictedForUsers: o.Lifecycle.RestrictedForUsers}),
			"~ option lifecycle")
	}
	if changed(o.NodeRouting, c.NodeRouting) {
		d.add(op(&raftv1.SetNodeRouting{Enabled: *o.NodeRouting}), "~ option nodeRouting")
	}
	if changed(o.MaxDevicesPerUser, c.MaxDevicesPerUser) {
		d.add(op(&raftv1.SetDeviceLimit{Max: *o.MaxDevicesPerUser}), "~ option maxDevicesPerUser")
	}
	return nil, nil
}

// texts are the policy and the identity rules (after the other changes: the policy can name a new group, and it stops
// to name a group before the group goes).
func (d *differ) texts() (func() error, error) {
	if d.doc.Policy != nil && (d.cur.Policy == nil || *d.doc.Policy != *d.cur.Policy) {
		d.add(op(&raftv1.SetPolicy{Text: *d.doc.Policy}), "~ policy")
	}
	if d.doc.IdentityRules != nil && (d.cur.IdentityRules == nil || *d.doc.IdentityRules != *d.cur.IdentityRules) {
		d.add(op(&raftv1.SetIdentityRules{Text: *d.doc.IdentityRules}), "~ identityRules")
	}
	return nil, nil
}

func wgOfferKey(o WireGuardOffer) string {
	return offerKey(ExitOffer{Profile: o.Profile, Group: o.Group})
}

// wireGuard is the difference of the WireGuard type (plan 58). The ranges change only while the gate is off: a gate
// that goes off comes before the ranges, a gate that goes on after them. The bridges come before the offers that name
// them; the deletions (offers, then bridges) are last.
func (d *differ) wireGuard() (func() error, error) {
	if d.doc.WireGuard == nil {
		return nil, nil
	}
	doc, cur := d.doc.WireGuard, d.cur.WireGuard
	if cur == nil {
		cur = &WireGuard{}
	}
	ranges := func(w *WireGuard) WireGuardRanges {
		if w.Ranges == nil {
			return WireGuardRanges{}
		}
		return *w.Ranges
	}
	perUser := func(w *WireGuard) int32 {
		if w.PeersPerUser == nil {
			return DefaultWireGuardPeersPerUser
		}
		return *w.PeersPerUser
	}
	gateChanged := doc.MaxLifetime != cur.MaxLifetime || perUser(doc) != perUser(cur)
	gate := func() {
		line := "~ WireGuard gate"
		if doc.MaxLifetime == 0 {
			line = "~ WireGuard gate off"
		}
		d.add(op(&raftv1.SetWireGuardGate{MaxLifetimeMs: int64(doc.MaxLifetime), PeersPerUser: perUser(doc)}), line)
	}
	if gateChanged && doc.MaxLifetime == 0 {
		gate()
	}
	if r := ranges(doc); r != ranges(cur) {
		d.add(op(&raftv1.SetWireGuardRanges{Cidr4: r.IPv4, Cidr6: r.IPv6}), "~ WireGuard ranges")
	}
	if gateChanged && doc.MaxLifetime != 0 {
		gate()
	}
	for _, n := range names(doc.Bridges) {
		b := doc.Bridges[n]
		old, exists := cur.Bridges[n]
		if exists && old == b {
			continue
		}
		id, _, err := d.idOrNew(KindBridge, n)
		if err != nil {
			return nil, err
		}
		dev, node, err := d.host(Gateway{Device: b.Device, Node: b.Node})
		if err != nil {
			return nil, fmt.Errorf("wireguard.bridges.%s: %w", n, err)
		}
		line := "~ WireGuard bridge " + n
		if !exists {
			line = "+ WireGuard bridge " + n
		}
		d.add(op(&raftv1.PutWireGuardBridge{Id: id, Name: n, DeviceId: dev, NodeId: node, Endpoint: b.Endpoint,
			DnsForward: b.DNSForward}), line)
	}
	curOffers := map[string]WireGuardOffer{}
	for _, o := range cur.Offers {
		curOffers[wgOfferKey(o)] = o
	}
	docOffers := map[string]bool{}
	for _, o := range doc.Offers {
		k := wgOfferKey(o)
		if docOffers[k] {
			return nil, fmt.Errorf("wireguard.offers: two offers of the %s", k)
		}
		docOffers[k] = true
		if old, ok := curOffers[k]; ok && reflect.DeepEqual(old, o) {
			continue
		}
		kind, target, err := d.offerTarget(ExitOffer{Profile: o.Profile, Group: o.Group})
		if err != nil {
			return nil, fmt.Errorf("wireguard.offers: %w", err)
		}
		bridges, err := d.ids(KindBridge, o.Bridges)
		if err != nil {
			return nil, fmt.Errorf("wireguard.offers (%s): %w", k, err)
		}
		d.add(op(&raftv1.SetWireGuardOffer{TargetKind: kind, TargetId: target, BridgeIds: bridges,
			Groups: or(o.Groups, DefaultWireGuardGroups), Approval: or(o.Approval, DefaultWireGuardApproval)}),
			"~ WireGuard offer of the "+k)
	}
	return func() error {
		for _, k := range names(curOffers) {
			if docOffers[k] {
				continue
			}
			o := curOffers[k]
			kind, target, err := d.offerTarget(ExitOffer{Profile: o.Profile, Group: o.Group})
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.SetWireGuardOffer{TargetKind: kind, TargetId: target, Clear: true}),
				"- WireGuard offer of the "+k)
		}
		for _, n := range names(cur.Bridges) {
			if _, ok := doc.Bridges[n]; ok {
				continue
			}
			id, err := d.id(KindBridge, n)
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.DeleteWireGuardBridge{Id: id}), "- WireGuard bridge "+n)
		}
		return nil
	}, nil
}

func serviceOfferKey(o ServiceOffer) string {
	return offerKey(ExitOffer{Profile: o.Profile, Group: o.Group})
}

// services is the difference of the services type (plan 61): the gate, the services of the admins and the offers. A
// service of an admin changes only while the gate is on: a gate that goes on comes first, a gate that goes off after
// the services and the offers. The removed services come before the new ones (a new service can take a name of a
// removed one). The offers that go are last. The services that devices publish are not in the document.
func (d *differ) services() (func() error, error) {
	if d.doc.Services == nil {
		return nil, nil
	}
	doc, cur := d.doc.Services, d.cur.Services
	if cur == nil {
		cur = &Services{}
	}
	gate := or(doc.Gate, DefaultServicesGate)
	gateChanged := gate != or(cur.Gate, DefaultServicesGate)
	setGate := func() {
		d.add(op(&raftv1.SetDeviceServices{Mode: gate}), "~ services gate "+gate)
	}
	if gateChanged && gate != DefaultServicesGate {
		setGate()
	}
	for _, n := range names(cur.Services) {
		if _, ok := doc.Services[n]; ok {
			continue
		}
		id, err := d.id(KindService, n)
		if err != nil {
			return nil, err
		}
		d.remove(op(&raftv1.RemoveService{Id: id}), "- service "+n+" (it ends its identities)")
	}
	for _, n := range names(doc.Services) {
		x := doc.Services[n]
		old, exists := cur.Services[n]
		if exists && reflect.DeepEqual(x, old) {
			continue
		}
		if gate == DefaultServicesGate && !gateChanged {
			return nil, fmt.Errorf("services.services.%s: the gate is off: a service changes only with the gate "+
				"profiles or all", n)
		}
		id, _, err := d.idOrNew(KindService, n)
		if err != nil {
			return nil, err
		}
		hosts, err := d.ids(KindDevice, x.Hosts)
		if err != nil {
			return nil, fmt.Errorf("services.services.%s: %w", n, err)
		}
		groups, err := d.ids(KindGroup, x.Groups)
		if err != nil {
			return nil, fmt.Errorf("services.services.%s: %w", n, err)
		}
		slices.Sort(hosts) // the state wants the IDs sorted
		slices.Sort(groups)
		line := "~ service " + n
		if !exists {
			line = "+ service " + n
		}
		d.add(op(&raftv1.PutService{Id: id, Name: n, HostIds: hosts, Ports: x.Ports, Groups: groups,
			ZoneNames: x.ZoneNames, Identity: x.Identity, IdentityStrict: x.IdentityStrict}), line)
	}
	curOffers := map[string]ServiceOffer{}
	for _, o := range cur.Offers {
		curOffers[serviceOfferKey(o)] = o
	}
	docOffers := map[string]bool{}
	for _, o := range doc.Offers {
		k := serviceOfferKey(o)
		if docOffers[k] {
			return nil, fmt.Errorf("services.offers: two offers of the %s", k)
		}
		docOffers[k] = true
		if old, ok := curOffers[k]; ok && reflect.DeepEqual(old, o) {
			continue
		}
		kind, target, err := d.offerTarget(ExitOffer{Profile: o.Profile, Group: o.Group})
		if err != nil {
			return nil, fmt.Errorf("services.offers: %w", err)
		}
		groups, err := d.ids(KindGroup, o.Groups)
		if err != nil {
			return nil, fmt.Errorf("services.offers (%s): %w", k, err)
		}
		slices.Sort(groups)
		d.add(op(&raftv1.PutServiceOffer{TargetKind: kind, TargetId: target, Groups: groups, Own: o.Own, Max: o.Max,
			LifetimeMs: int64(o.Lifetime), Approval: or(o.Approval, DefaultServiceApproval), ZoneNames: o.ZoneNames,
			Identity: o.Identity, IdentityStrict: o.IdentityStrict}),
			"~ service offer of the "+k)
	}
	if gateChanged && gate == DefaultServicesGate {
		setGate()
	}
	return func() error {
		for _, k := range names(curOffers) {
			if docOffers[k] {
				continue
			}
			o := curOffers[k]
			kind, target, err := d.offerTarget(ExitOffer{Profile: o.Profile, Group: o.Group})
			if err != nil {
				return err
			}
			d.remove(op(&raftv1.PutServiceOffer{TargetKind: kind, TargetId: target, Clear: true}),
				"- service offer of the "+k)
		}
		return nil
	}, nil
}
