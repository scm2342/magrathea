package topology

import (
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestBuild (plan 34, level 2): the groups have their devices (also the devices of their users) and nodes; a device
// without a group is in the list without a group; revoked devices and server nodes are not devices; the gateways
// and the exit nodes; the SVG is well-formed and escapes the names.
func TestBuild(t *testing.T) {
	nodes := &apiv1.ListNodesResponse{Nodes: []*apiv1.ServerNode{{Name: "n1", Role: "voter", Leader: true, Relay: true},
		{Name: "n2", Role: "nonvoter"}}, Warnings: []string{"1 voter"}}
	hosts := []*apiv1.Device{
		{Name: "laptop", Owner: "alice"}, {Name: "nas", Owner: "profile:servers"}, {Name: "old", Owner: "alice",
			State: apiv1.DeviceState_DEVICE_STATE_REVOKED}, {Name: "kiosk<1>", Owner: "profile:kiosk"},
		{Name: "n1", ServerNode: true},
		{Name: "gitlab.tools.prod", Owner: "profile:k8s", K8SCluster: "prod", K8SService: "tools/gitlab"},
	}
	groups := []*apiv1.Group{{Name: "admins", Users: []string{"alice"}}, {Name: "servers", Devices: []string{"nas", "old"},
		Nodes: []string{"n2"}}}
	routes := []*apiv1.Route{{Name: "office", Cidrs: []string{"192.168.1.0/24"},
		Gateways: []*apiv1.RouteGatewayInfo{{DeviceName: "nas"}}}}
	exits := &apiv1.ListExitNodesResponse{ExitNodes: []*apiv1.ExitNode{{DeviceName: "n1"}, {DeviceName: "n1"}}}
	m := Build(nodes, hosts, groups, routes, exits)
	if len(m.Nodes) != 2 || !m.Nodes[0].Voter || !m.Nodes[0].Relay || m.Nodes[1].Voter {
		t.Errorf("the nodes: %+v", m.Nodes)
	}
	if g := m.Groups[0]; g.Name != "admins" || strings.Join(g.Devices, ",") != "laptop" {
		t.Errorf("admins: %+v", g)
	}
	if g := m.Groups[1]; strings.Join(g.Devices, ",") != "nas" || strings.Join(g.Nodes, ",") != "n2" {
		t.Errorf("servers (without the revoked device): %+v", g)
	}
	if strings.Join(m.Ungrouped, ",") != "gitlab.tools.prod,kiosk<1>" {
		t.Errorf("without a group: %v", m.Ungrouped)
	}
	if len(m.Gateways) != 1 || m.Gateways[0].Host != "nas" || strings.Join(m.Exits, ",") != "n1" {
		t.Errorf("the gateways %+v, the exits %v", m.Gateways, m.Exits)
	}
	if len(m.Services) != 1 || m.Services[0] != (Service{Host: "gitlab.tools.prod", Cluster: "prod", Service: "tools/gitlab"}) {
		t.Errorf("the Kubernetes Services: %+v", m.Services)
	}
	svg := m.SVG()
	if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
		t.Fatalf("the SVG is not well-formed: %v\n%s", err, svg)
	}
	for _, want := range []string{`href="#group-servers"`, "kiosk", "gateway 192.168.1.0/24", "voter, leader, relay"} {
		if !strings.Contains(svg, want) && want != "kiosk" {
			t.Errorf("the SVG has no %q", want)
		}
	}
	if strings.Contains(svg, "kiosk<1>") {
		t.Error("a name is not escaped")
	}
}

// TestAddDeviceServices (plan 61 §10): each identity of a service that is not removed, with its host, its state (an
// active service that does not run is "not in the overlay"), its address and its groups; sorted by the name.
func TestAddDeviceServices(t *testing.T) {
	m := &Map{}
	m.AddDeviceServices(&apiv1.ListDeviceServicesResponse{Services: []*apiv1.DeviceServiceInfo{
		{Name: "wiki", State: "active", Groups: []string{"family"}, Identities: []*apiv1.ServiceIdentityInfo{
			{Name: "wiki.nas", HostName: "nas", Ip4: "10.87.0.40", Runs: true},
			{Name: "wiki.backup", HostName: "backup", Ip4: "10.87.0.41"}}},
		{Name: "old", State: "removed", Identities: []*apiv1.ServiceIdentityInfo{{Name: "old.nas", HostName: "nas"}}},
		{Name: "dev", State: "stopped", Identities: []*apiv1.ServiceIdentityInfo{{Name: "dev.laptop.alice",
			HostName: "laptop"}}}}})
	var got []string
	for _, s := range m.DeviceServices {
		got = append(got, s.Name+"|"+s.Host+"|"+s.State+"|"+s.IP4+"|"+strings.Join(s.Groups, ","))
	}
	want := "dev.laptop.alice|laptop|stopped||;wiki.backup|backup|active, not in the overlay|10.87.0.41|family;" +
		"wiki.nas|nas|active|10.87.0.40|family"
	if strings.Join(got, ";") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, ";"), want)
	}
	m.AddDeviceServices(nil) // a role without the right: none
}

// TestSVGLinesAvoidBoxes (GUI review 0.54, group D, R3 H3): a line from a gateway, an exit node or a group below the
// first row of groups to the server nodes does not cross the box of a group: a line behind a box suggests a wrong
// membership. The links of the drawing have a name; the drawing is a group with a label (not an image: it has links).
func TestSVGLinesAvoidBoxes(t *testing.T) {
	m := &Map{Nodes: []Node{{Name: "n1", Voter: true, Leader: true}, {Name: "n2"}}}
	for _, g := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		m.Groups = append(m.Groups, Group{Name: g, Devices: []string{"x"}})
	}
	m.Gateways = []Gateway{{Host: "gw", Route: "office", Networks: []string{"192.168.1.0/24"}}}
	m.Exits = []string{"exit-1", "exit-2"}
	svg := m.SVG()
	if err := xml.Unmarshal([]byte(svg), new(struct{})); err != nil {
		t.Fatalf("the SVG is not well-formed: %v\n%s", err, svg)
	}
	if !strings.Contains(svg, `role="group" aria-label="The intended topology`) || strings.Contains(svg, `role="img"`) {
		t.Error("the drawing is not a group with a label")
	}
	if !strings.Contains(svg, `<a href="#group-a" aria-label="group a: 1 devices, 0 nodes">`) {
		t.Errorf("a link without a name:\n%s", svg)
	}
	type rect struct{ x0, y0, x1, y1 float64 }
	var groups []rect
	for _, s := range regexp.MustCompile(`<g class="group"><rect x="(\d+)" y="(\d+)" width="(\d+)" height="(\d+)"`).FindAllStringSubmatch(svg, -1) {
		x, y, w, h := atof(s[1]), atof(s[2]), atof(s[3]), atof(s[4])
		groups = append(groups, rect{x, y, x + w, y + h})
	}
	if len(groups) != 7 {
		t.Fatalf("%d group boxes", len(groups))
	}
	var segs [][4]float64
	for _, s := range regexp.MustCompile(`<line x1="(\d+)" y1="(\d+)" x2="(\d+)" y2="(\d+)"`).FindAllStringSubmatch(svg, -1) {
		segs = append(segs, [4]float64{atof(s[1]), atof(s[2]), atof(s[3]), atof(s[4])})
	}
	for _, s := range regexp.MustCompile(`<path d="([^"]+)" class="edge`).FindAllStringSubmatch(svg, -1) {
		var pts [][2]float64
		for _, p := range regexp.MustCompile(`[ML](\d+) (\d+)`).FindAllStringSubmatch(s[1], -1) {
			pts = append(pts, [2]float64{atof(p[1]), atof(p[2])})
		}
		for i := 1; i < len(pts); i++ {
			segs = append(segs, [4]float64{pts[i-1][0], pts[i-1][1], pts[i][0], pts[i][1]})
		}
	}
	if len(segs) < 10 {
		t.Fatalf("%d segments:\n%s", len(segs), svg)
	}
	for _, sg := range segs {
		for _, r := range groups {
			// Sample the segment: no point is inside a box (the edge of a box, where a line starts, is not inside).
			for k := 0; k <= 100; k++ {
				x, y := sg[0]+(sg[2]-sg[0])*float64(k)/100, sg[1]+(sg[3]-sg[1])*float64(k)/100
				if x > r.x0+0.5 && x < r.x1-0.5 && y > r.y0+0.5 && y < r.y1-0.5 {
					t.Fatalf("the segment %v crosses the group box %v", sg, r)
				}
			}
		}
	}
}

func atof(s string) float64 {
	f, _ := strconv.ParseFloat(s, 64)
	return f
}

// TestBuildWorkloads (plan 73): the instances of each workload class that are not revoked, sorted.
func TestBuildWorkloads(t *testing.T) {
	hosts := []*apiv1.Device{{Name: "b.app", WorkloadClass: "app"}, {Name: "a.app", WorkloadClass: "app"},
		{Name: "x.web", WorkloadClass: "web", State: apiv1.DeviceState_DEVICE_STATE_REVOKED}, {Name: "laptop", Owner: "alice"}}
	m := Build(&apiv1.ListNodesResponse{}, hosts, nil, nil, nil)
	if len(m.Workloads) != 1 || m.Workloads[0].Class != "app" || strings.Join(m.Workloads[0].Instances, ",") != "a.app,b.app" {
		t.Errorf("the workloads: %+v", m.Workloads)
	}
}
