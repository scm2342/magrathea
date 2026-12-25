package mcp

import (
	"context"
	"errors"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/ids"
)

// RouteInfo is a route of list_routes (plans/24).
type RouteInfo struct {
	Name            string        `json:"name"`
	CIDRs           []string      `json:"cidrs"`
	Gateways        []GatewayInfo `json:"gateways"`
	Routed          bool          `json:"routed,omitempty"`
	SiteConnections bool          `json:"site_connections,omitempty"`
}

type GatewayInfo struct {
	Device     string `json:"device"`          // the name of the device or of the server node
	Owner      string `json:"owner,omitempty"` // the login; empty: a service device
	Weight     uint32 `json:"weight"`
	State      string `json:"state"`
	ServerNode bool   `json:"server_node,omitempty"` // plan 27
	ID         string `json:"id"`                    // the ID of the device or of the server node
}

type RouteList struct {
	Routes []RouteInfo `json:"routes"`
}

func (t *tools) listRoutes(ctx context.Context, _ none) (RouteList, error) {
	rs, err := t.b.Routes(ctx)
	if err != nil {
		return RouteList{}, err
	}
	out := RouteList{Routes: []RouteInfo{}}
	for _, r := range rs {
		ri := RouteInfo{Name: r.GetName(), CIDRs: r.GetCidrs(), Routed: r.GetRouted(), SiteConnections: r.GetSiteConnections(),
			Gateways: []GatewayInfo{}}
		for _, g := range r.GetGateways() {
			ri.Gateways = append(ri.Gateways, GatewayInfo{Device: g.GetDeviceName(), Owner: g.GetOwner(), Weight: g.GetWeight(),
				State: g.GetState(), ServerNode: g.GetServerNode(), ID: g.GetDeviceId() + g.GetNodeId()})
		}
		out.Routes = append(out.Routes, ri)
	}
	return out, nil
}

type ExitNodeInfo struct {
	Name       string `json:"name"`
	Device     string `json:"device"` // the name of the device or of the server node
	Owner      string `json:"owner,omitempty"`
	State      string `json:"state"`
	ServerNode bool   `json:"server_node,omitempty"` // plan 27
	ID         string `json:"id"`                    // the ID of the exit node
	HostID     string `json:"host_id"`               // the ID of the device or of the server node
}

type ExitOffer struct {
	Target            string   `json:"target"` // profile:<name> or group:<name>
	TargetID          string   `json:"target_id"`
	Mode              string   `json:"mode"`
	ExitNodes         []string `json:"exit_nodes"`
	KillSwitch        string   `json:"kill_switch"`
	BlockLocalNetwork bool     `json:"block_local_network,omitempty"`
}

type ExitNodeList struct {
	ExitNodes []ExitNodeInfo `json:"exit_nodes"`
	Offers    []ExitOffer    `json:"offers"`
}

func (t *tools) listExitNodes(ctx context.Context, _ none) (ExitNodeList, error) {
	l, err := t.b.ExitNodes(ctx)
	if err != nil {
		return ExitNodeList{}, err
	}
	out := ExitNodeList{ExitNodes: []ExitNodeInfo{}, Offers: []ExitOffer{}}
	for _, e := range l.GetExitNodes() {
		out.ExitNodes = append(out.ExitNodes, ExitNodeInfo{Name: e.GetName(), Device: e.GetDeviceName(), Owner: e.GetOwner(),
			State: e.GetState(), ServerNode: e.GetServerNode(), ID: e.GetId(), HostID: e.GetDeviceId() + e.GetNodeId()})
	}
	for _, o := range l.GetOffers() {
		out.Offers = append(out.Offers, ExitOffer{Target: o.GetTargetKind() + ":" + o.GetTargetName(), TargetID: o.GetTargetId(),
			Mode:      o.GetMode(),
			ExitNodes: append([]string{}, o.GetExitNodes()...), KillSwitch: o.GetKillSwitch(),
			BlockLocalNetwork: o.GetBlockLocalNetwork()})
	}
	return out, nil
}

type RouteInput struct {
	Name            string   `json:"name" jsonschema:"the name of the route (route:<name> in the policy)"`
	CIDRs           []string `json:"cidrs" jsonschema:"the site networks, for example 192.168.10.0/24"`
	Gateways        []string `json:"gateways,omitempty" jsonschema:"the gateway devices; <device>:<weight> sets the weight (default 1)"`
	Routed          bool     `json:"routed,omitempty" jsonschema:"real routing instead of NAT (the site needs a route to the overlay)"`
	SiteConnections bool     `json:"site_connections,omitempty" jsonschema:"new connections from the site into the overlay pass the gateways"`
}

func (t *tools) proposeRoute(ctx context.Context, in RouteInput) ([]*raftv1.Operation, error) {
	op := &raftv1.PutRoute{Name: in.Name, Cidrs: in.CIDRs, Routed: in.Routed, SiteConnections: in.SiteConnections}
	rs, err := t.b.Routes(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if r.GetName() == in.Name {
			op.Id = r.GetId()
		}
	}
	if op.Id == "" {
		if op.Id, err = t.b.NewID(ids.Route); err != nil {
			return nil, err
		}
	}
	for _, g := range in.Gateways {
		name, weight := g, uint32(1)
		var w uint32
		if i := lastColon(g); i > 0 {
			if _, err := fmt.Sscanf(g[i+1:], "%d", &w); err != nil || w == 0 {
				return nil, fmt.Errorf("gateway %q: the weight after the colon must be a number of 1 or more", g)
			}
			name, weight = g[:i], w
		}
		device, node, err := t.hostID(ctx, name)
		if err != nil {
			return nil, err
		}
		op.Gateways = append(op.Gateways, &raftv1.RouteGateway{DeviceId: device, NodeId: node, Weight: weight})
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

func lastColon(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ':' {
			return i
		}
	}
	return -1
}

type RouteName struct {
	Name string `json:"name" jsonschema:"the name of the route"`
}

func (t *tools) proposeRouteRemove(ctx context.Context, in RouteName) ([]*raftv1.Operation, error) {
	rs, err := t.b.Routes(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		if r.GetName() == in.Name {
			return []*raftv1.Operation{admin.Op(&raftv1.DeleteRoute{Id: r.GetId()})}, nil
		}
	}
	return nil, notFound("route", in.Name, "list_routes", "routes")
}

type ExitNodeInput struct {
	Name   string `json:"name" jsonschema:"the name of the exit node (exit:<name> in the policy)"`
	Device string `json:"device" jsonschema:"the device or server node that sends the internet traffic"`
}

// hostID returns the ID of the device, or else of the server node, with the name (one namespace, plan 26).
func (t *tools) hostID(ctx context.Context, name string) (device, node string, err error) {
	d, derr := t.b.Device(ctx, name)
	if derr == nil {
		return d.GetId(), "", nil
	}
	if id, err := t.namedNodeID(ctx, name); err == nil {
		return "", id, nil
	}
	return "", "", derr
}

func (t *tools) proposeExitNode(ctx context.Context, in ExitNodeInput) ([]*raftv1.Operation, error) {
	device, node, err := t.hostID(ctx, in.Device)
	if err != nil {
		return nil, err
	}
	l, err := t.b.ExitNodes(ctx)
	if err != nil {
		return nil, err
	}
	op := &raftv1.PutExitNode{Name: in.Name, DeviceId: device, NodeId: node}
	for _, e := range l.GetExitNodes() {
		if e.GetName() == in.Name {
			op.Id = e.GetId()
		}
	}
	if op.Id == "" {
		if op.Id, err = t.b.NewID(ids.ExitNode); err != nil {
			return nil, err
		}
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type ExitOfferInput struct {
	Profile           string   `json:"profile,omitempty" jsonschema:"the offer of the devices of this profile"`
	Group             string   `json:"group,omitempty" jsonschema:"the offer of the devices with this group"`
	Mode              string   `json:"mode" jsonschema:"off, optional, default-on or required; clear removes the offer" enum:"off,optional,default-on,required,clear"`
	ExitNodes         []string `json:"exit_nodes,omitempty" jsonschema:"the offered exit nodes"`
	KillSwitch        string   `json:"kill_switch,omitempty" jsonschema:"default (on for required), on or off" enum:"default,on,off"`
	BlockLocalNetwork bool     `json:"block_local_network,omitempty" jsonschema:"the local network goes through the exit node too"`
	Priority          int      `json:"priority,omitempty" jsonschema:"the order of the offers of a device: the highest wins"`
}

func (t *tools) proposeExitOffer(ctx context.Context, in ExitOfferInput) ([]*raftv1.Operation, error) {
	op := &raftv1.SetExitOffer{Mode: in.Mode, KillSwitch: in.KillSwitch, BlockLocalNetwork: in.BlockLocalNetwork,
		Priority: int32(in.Priority)}
	if op.KillSwitch == "" {
		op.KillSwitch = "default"
	}
	if in.Mode == "clear" {
		op.Mode, op.Clear = "", true
	}
	switch {
	case (in.Profile == "") == (in.Group == ""):
		return nil, errors.New("exactly one of profile and group")
	case in.Profile != "":
		p, err := t.b.Profile(ctx, in.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, notFound("profile", in.Profile, "list_profiles", "profiles")
		}
		op.TargetKind, op.TargetId = "profile", p.GetId()
	default:
		id, err := t.b.GroupID(ctx, in.Group)
		if err != nil {
			return nil, err
		}
		op.TargetKind, op.TargetId = "group", id
	}
	l, err := t.b.ExitNodes(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range in.ExitNodes {
		found := false
		for _, e := range l.GetExitNodes() {
			if e.GetName() == n {
				op.ExitNodeIds, found = append(op.ExitNodeIds, e.GetId()), true
			}
		}
		if !found {
			return nil, notFound("exit node", n, "list_exit_nodes", "exit nodes")
		}
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}

type SettingsInput struct {
	Device string `json:"device,omitempty" jsonschema:"a device name: also its effective settings"`
}

type SettingEntry struct {
	Layer    string `json:"layer"` // network, profile:<name>, group:<name>, device:<name>
	Key      string `json:"key"`
	Value    string `json:"value,omitempty"` // JSON
	Rule     string `json:"rule,omitempty"`
	Priority int32  `json:"priority,omitempty"`
	TargetID string `json:"target_id,omitempty"` // the ID of the profile, group or device
}

type EffectiveSetting struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Rule   string `json:"rule"`
	Source string `json:"source"`
}

type SettingList struct {
	Entries   []SettingEntry     `json:"entries"`
	Effective []EffectiveSetting `json:"effective,omitempty"`
	Conflicts []string           `json:"conflicts,omitempty"`
}

func (t *tools) listSettings(ctx context.Context, in SettingsInput) (SettingList, error) {
	l, err := t.b.Settings(ctx, in.Device)
	if err != nil {
		return SettingList{}, err
	}
	out := SettingList{Entries: []SettingEntry{}, Conflicts: l.GetConflicts()}
	for _, e := range l.GetEntries() {
		layer := e.GetLayer()
		if e.GetTargetName() != "" {
			layer += ":" + e.GetTargetName()
		}
		out.Entries = append(out.Entries, SettingEntry{Layer: layer, Key: e.GetKey(), Value: e.GetValue(), Rule: e.GetRule(),
			Priority: e.GetPriority(), TargetID: e.GetTargetId()})
	}
	for _, e := range l.GetEffective() {
		out.Effective = append(out.Effective, EffectiveSetting{Key: e.GetKey(), Value: e.GetValue(), Rule: e.GetRule(), Source: e.GetSource()})
	}
	return out, nil
}

type SettingInput struct {
	Layer    string `json:"layer" jsonschema:"network, profile, group or device"`
	Target   string `json:"target,omitempty" jsonschema:"the name of the profile, group or device"`
	Key      string `json:"key" jsonschema:"for example dns.mode, tun.mtu, routes.excluded"`
	Value    string `json:"value,omitempty" jsonschema:"the value as JSON, for example \"full\", 1400, [\"10.87.0.53\"]"`
	Rule     string `json:"rule,omitempty" jsonschema:"simple, advanced or locked" enum:"simple,advanced,locked"`
	Priority int32  `json:"priority,omitempty" jsonschema:"the layer group: the highest wins"`
}

func (t *tools) proposeSetting(ctx context.Context, in SettingInput) ([]*raftv1.Operation, error) {
	op := &raftv1.SetSetting{Layer: in.Layer, Key: in.Key, Value: in.Value, Rule: in.Rule, Priority: in.Priority}
	switch in.Layer {
	case "network":
	case "profile":
		p, err := t.b.Profile(ctx, in.Target)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, notFound("profile", in.Target, "list_profiles", "profiles")
		}
		op.TargetId = p.GetId()
	case "group":
		id, err := t.b.GroupID(ctx, in.Target)
		if err != nil {
			return nil, err
		}
		op.TargetId = id
	case "device":
		d, err := t.b.Device(ctx, in.Target)
		if err != nil {
			return nil, err
		}
		op.TargetId = d.GetId()
	default:
		return nil, errors.New("layer: network, profile, group or device")
	}
	return []*raftv1.Operation{admin.Op(op)}, nil
}
