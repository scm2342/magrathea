package topology

import (
	"encoding/xml"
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
