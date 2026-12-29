// Package topology is the intended topology of a network (release 0.25, plan 34, level 2): the server nodes, the
// groups with their hosts, the gateways with the networks of their routes, and the exit nodes. It comes from the read
// APIs of the admin roles (the frontends have them already); the web GUI draws it as SVG on the server (no script
// library: the CSP of the GUI), and MCP gives it as JSON.
package topology

import (
	"cmp"
	"fmt"
	"html"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// Map is the intended topology.
type Map struct {
	Nodes     []Node    `json:"server_nodes"`
	Groups    []Group   `json:"groups"`
	Ungrouped []string  `json:"ungrouped_devices,omitempty"` // devices without a group (only mg:member)
	Gateways  []Gateway `json:"gateways,omitempty"`
	Exits     []string  `json:"exit_nodes,omitempty"`   // the hosts that offer an exit node
	Services  []Service `json:"k8s_services,omitempty"` // the proxies of the Kubernetes Services (the kind service)
	// DeviceServices are the identities of the services of devices (plan 61 §10): each with its host and its groups.
	DeviceServices []DeviceService `json:"device_services,omitempty"`
	Workloads      []Workload      `json:"workloads,omitempty"` // the instances of the workload classes (plan 73)
	Warnings       []string        `json:"warnings,omitempty"`
}

// Node is a server node: a lighthouse and a CA host; a voter or not; maybe a relay.
type Node struct {
	Name   string `json:"name"`
	Voter  bool   `json:"voter"`
	Relay  bool   `json:"relay,omitempty"`
	Leader bool   `json:"leader,omitempty"`
	IP4    string `json:"ip4"`
}

// Role is the role of the node in words: voter or non-voter, leader, relay (the drawing and the table of the page).
func (n Node) Role() string {
	role := "non-voter"
	if n.Voter {
		role = "voter"
	}
	if n.Leader {
		role += ", leader"
	}
	if n.Relay {
		role += ", relay"
	}
	return role
}

// Group is a group with its hosts: the devices (also the devices of its users) and the server nodes.
type Group struct {
	Name    string   `json:"name"`
	Devices []string `json:"devices,omitempty"`
	Nodes   []string `json:"server_nodes,omitempty"`
}

// Service is the proxy of a Kubernetes Service (release 0.47, plan 56): a device of the kind service.
type Service struct {
	Host    string `json:"host"`
	Cluster string `json:"cluster"`
	Service string `json:"service"` // <namespace>/<service>
}

// Workload is a workload class with its instances that are not revoked (plan 73), sorted.
type Workload struct {
	Class     string   `json:"class"`
	Instances []string `json:"instances"`
}

// DeviceService is the identity of a service on its host (plan 61 §10): its own name, address and groups.
type DeviceService struct {
	Name    string   `json:"name"`
	Host    string   `json:"host"`
	Service string   `json:"service"`
	State   string   `json:"state"` // the state of the service and "not in the overlay" (admin.ServiceIdentity)
	IP4     string   `json:"ip4,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// AddDeviceServices adds the identities of the services of devices (the answer of ListDeviceServices; nil: none).
func (m *Map) AddDeviceServices(v *apiv1.ListDeviceServicesResponse) {
	for _, s := range v.GetServices() {
		if s.GetState() == "removed" {
			continue
		}
		for _, id := range s.GetIdentities() {
			st := s.GetState()
			if st == "active" && !id.GetRuns() {
				st += ", not in the overlay"
			}
			m.DeviceServices = append(m.DeviceServices, DeviceService{Name: id.GetName(), Host: id.GetHostName(),
				Service: s.GetName(), State: st, IP4: id.GetIp4(), Groups: slices.Clone(s.GetGroups())})
		}
	}
	slices.SortFunc(m.DeviceServices, func(a, b DeviceService) int { return cmp.Compare(a.Name, b.Name) })
}

// Gateway is a host that routes the networks of a route (plans/24).
type Gateway struct {
	Host     string   `json:"host"`
	Route    string   `json:"route"`
	Networks []string `json:"networks"`
}

// Build makes the map from the answers of the read APIs. Revoked devices are not in it.
func Build(nodes *apiv1.ListNodesResponse, hosts []*apiv1.Device, groups []*apiv1.Group, routes []*apiv1.Route,
	exits *apiv1.ListExitNodesResponse) *Map {
	m := &Map{Warnings: nodes.GetWarnings()}
	for _, n := range nodes.GetNodes() {
		m.Nodes = append(m.Nodes, Node{Name: n.GetName(), Voter: n.GetRole() == "voter", Relay: n.GetRelay(),
			Leader: n.GetLeader(), IP4: n.GetIp4()})
	}
	byOwner := map[string][]string{}
	devices := map[string]bool{}
	for _, h := range hosts {
		if h.GetServerNode() || h.GetState() == apiv1.DeviceState_DEVICE_STATE_REVOKED {
			continue
		}
		devices[h.GetName()] = true
		if h.GetK8SService() != "" {
			m.Services = append(m.Services, Service{Host: h.GetName(), Cluster: h.GetK8SCluster(), Service: h.GetK8SService()})
		}
		if c := h.GetWorkloadClass(); c != "" {
			i := slices.IndexFunc(m.Workloads, func(w Workload) bool { return w.Class == c })
			if i < 0 {
				i = len(m.Workloads)
				m.Workloads = append(m.Workloads, Workload{Class: c})
			}
			m.Workloads[i].Instances = append(m.Workloads[i].Instances, h.GetName())
		}
		if h.GetOwner() != "" {
			byOwner[h.GetOwner()] = append(byOwner[h.GetOwner()], h.GetName())
		}
	}
	grouped := map[string]bool{}
	for _, g := range groups {
		mg := Group{Name: g.GetName(), Nodes: slices.Clone(g.GetNodes())}
		for _, d := range g.GetDevices() {
			if devices[d] {
				mg.Devices = append(mg.Devices, d)
			}
		}
		for _, u := range g.GetUsers() {
			mg.Devices = append(mg.Devices, byOwner[u]...)
		}
		slices.Sort(mg.Devices)
		mg.Devices = slices.Compact(mg.Devices)
		for _, d := range mg.Devices {
			grouped[d] = true
		}
		m.Groups = append(m.Groups, mg)
	}
	for d := range devices {
		if !grouped[d] {
			m.Ungrouped = append(m.Ungrouped, d)
		}
	}
	slices.Sort(m.Ungrouped)
	for _, r := range routes {
		for _, gw := range r.GetGateways() {
			m.Gateways = append(m.Gateways, Gateway{Host: gw.GetDeviceName(), Route: r.GetName(), Networks: r.GetCidrs()})
		}
	}
	for _, e := range exits.GetExitNodes() {
		m.Exits = append(m.Exits, e.GetDeviceName())
	}
	slices.SortFunc(m.Services, func(a, b Service) int { return cmp.Compare(a.Host, b.Host) })
	slices.SortFunc(m.Workloads, func(a, b Workload) int { return cmp.Compare(a.Class, b.Class) })
	for _, w := range m.Workloads {
		slices.Sort(w.Instances)
	}
	slices.Sort(m.Exits)
	m.Exits = slices.Compact(m.Exits)
	slices.SortFunc(m.Gateways, func(a, b Gateway) int { return cmp.Or(cmp.Compare(a.Route, b.Route), cmp.Compare(a.Host, b.Host)) })
	return m
}

// The sizes of the drawing (pixels).
const (
	boxW, boxH = 170, 44
	gapX, gapY = 20, 30
	perRow     = 5
)

// SVG draws the map: the server nodes in the top row, the groups below them (a box with the number of hosts; a link
// to the list of its hosts at #group-<name>), and the gateways with their networks and the exit nodes at the bottom.
// The links are to anchors of the same page; the drawing has no script.
func (m *Map) SVG() string {
	var b strings.Builder
	type box struct {
		x, y        int
		title, note string
		class, href string
	}
	var boxes []box
	row := func(y int, items []box) int {
		for i := range items {
			items[i].x = gapX + (i%perRow)*(boxW+gapX)
			items[i].y = y + (i/perRow)*(boxH+gapY)
		}
		boxes = append(boxes, items...)
		if len(items) == 0 {
			return y
		}
		return y + ((len(items)-1)/perRow+1)*(boxH+gapY)
	}
	var nodes []box
	for _, n := range m.Nodes {
		nodes = append(nodes, box{title: n.Name, note: n.Role(), class: "node"})
	}
	y := row(gapY, nodes)
	topEnd := y
	var groups []box
	for _, g := range m.Groups {
		groups = append(groups, box{title: g.Name, note: fmt.Sprintf("%d devices, %d nodes", len(g.Devices), len(g.Nodes)),
			class: "group", href: "#group-" + g.Name})
	}
	if len(m.Ungrouped) > 0 {
		groups = append(groups, box{title: "(no group)", note: fmt.Sprintf("%d devices", len(m.Ungrouped)), class: "group",
			href: "#group-"})
	}
	y = row(y, groups)
	var edge []box
	for _, gw := range m.Gateways {
		edge = append(edge, box{title: gw.Host, note: "gateway " + strings.Join(gw.Networks, " "), class: "gateway"})
	}
	for _, e := range m.Exits {
		edge = append(edge, box{title: e, note: "exit node to the internet", class: "exit"})
	}
	y = row(y, edge)
	w := gapX + perRow*(boxW+gapX)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" class="topology" viewBox="0 0 %d %d" width="%d" height="%d" role="group" aria-label="The intended topology of the network">`,
		w, y, w, y)
	// The lines: each group and each gateway or exit node reaches the server nodes (the lighthouses). A box in the
	// first row below the server nodes has a straight line. A line from a lower row goes around the boxes (GUI review
	// 0.54): up into the gap above its box, to the gap between two columns, up in that gap, and along the gap below the
	// server nodes; a line behind the box of a group suggests a wrong membership.
	if len(nodes) > 0 {
		mid := nodes[0].x + boxW/2
		if len(nodes) > 1 {
			mid = (nodes[0].x + nodes[min(len(nodes), perRow)-1].x + boxW) / 2
		}
		for _, bx := range boxes {
			cls := "edge"
			if bx.class == "gateway" || bx.class == "exit" {
				cls += " " + bx.class
			}
			switch {
			case bx.class == "node":
			case bx.y == topEnd:
				fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" class="%s"/>`, bx.x+boxW/2, bx.y, mid, topEnd-gapY, cls)
			default:
				lane, up := bx.x-gapX/2, bx.y-gapY/2
				fmt.Fprintf(&b, `<path d="M%d %d L%d %d L%d %d L%d %d L%d %d L%d %d" class="%s"/>`, bx.x+boxW/2, bx.y,
					bx.x+boxW/2, up, lane, up, lane, topEnd-gapY/2, mid, topEnd-gapY/2, mid, topEnd-gapY, cls)
			}
		}
	}
	for _, bx := range boxes {
		if bx.href != "" {
			label := "group " + bx.title
			if bx.href == "#group-" {
				label = "the devices without a group"
			}
			fmt.Fprintf(&b, `<a href="%s" aria-label="%s">`, html.EscapeString(bx.href), html.EscapeString(label+": "+bx.note))
		}
		fmt.Fprintf(&b, `<g class="%s"><rect x="%d" y="%d" width="%d" height="%d" rx="6"/>`, bx.class, bx.x, bx.y, boxW, boxH)
		fmt.Fprintf(&b, `<text x="%d" y="%d" class="title">%s</text>`, bx.x+8, bx.y+18, html.EscapeString(clip(bx.title, 22)))
		fmt.Fprintf(&b, `<text x="%d" y="%d" class="note">%s</text></g>`, bx.x+8, bx.y+35, html.EscapeString(clip(bx.note, 28)))
		if bx.href != "" {
			b.WriteString(`</a>`)
		}
	}
	b.WriteString(`</svg>`)
	return b.String()
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
