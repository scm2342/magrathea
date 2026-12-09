package agent

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestGrantView (plan 47 §6.2, §6.3, ADR-0014): when the bundle says that the network requires a grant, the agent
// applies only the roles and the locks of its own copy, also when the bundle has more (a node can not make a grant
// larger). bundle.pb stays as it is.
func TestGrantView(t *testing.T) {
	raw := func(m proto.Message) []byte { b, _ := proto.Marshal(m); return b }
	a := &Agent{state: &State{DeviceID: "dev_1",
		Carrier: &DeviceGrantCopy{DocumentID: "doc_c", Content: raw(&signv1.Carrier{Routes: []string{"lab"}})},
		Locked: &DeviceGrantCopy{DocumentID: "doc_l", Content: raw(&signv1.LockedSettings{Settings: []*signv1.LockedSetting{
			{Key: "dns.mode", Value: `"full"`}}})}}}
	b := &apiv1.ConfigBundle{CarrierRequired: true, LockedRequired: true, ExitNode: true,
		GatewayRoutes: []*apiv1.GatewayRoute{{Name: "lab"}, {Name: "office"}},
		Settings: []*apiv1.Setting{{Key: "dns.mode", Value: `"full"`, Rule: "locked"}, {Key: "tun.mtu", Value: "1400", Rule: "locked"},
			{Key: "exit.mode", Value: `"optional"`, Rule: "locked"}}}
	v := a.grantView(b)
	if len(v.GetGatewayRoutes()) != 1 || v.GetGatewayRoutes()[0].GetName() != "lab" || v.GetExitNode() {
		t.Fatalf("the roles: %v exit %v", v.GetGatewayRoutes(), v.GetExitNode())
	}
	rules := map[string]string{}
	for _, s := range v.GetSettings() {
		rules[s.GetKey()] = s.GetRule()
	}
	if rules["dns.mode"] != "locked" || rules["tun.mtu"] != "simple" || rules["exit.mode"] != "locked" {
		t.Fatalf("the locks: %v", rules)
	}
	if len(b.GetGatewayRoutes()) != 2 || b.GetSettings()[1].GetRule() != "locked" {
		t.Fatal("the view changed the bundle")
	}
	// Not required (a node that says so gives the behaviour before the grants, not more): the bundle as it is.
	b.CarrierRequired, b.LockedRequired = false, false
	if v := a.grantView(b); len(v.GetGatewayRoutes()) != 2 || !v.GetExitNode() {
		t.Fatal("not required: filtered")
	}
	// Without a copy: no role.
	a.state.Carrier = nil
	b.CarrierRequired = true
	if v := a.grantView(b); len(v.GetGatewayRoutes()) != 0 || v.GetExitNode() {
		t.Fatal("without an acceptance: roles")
	}
}

// TestGrantViewNetworks (S-224): a route of the bundle with other networks than the accepted ones does not run.
func TestGrantViewNetworks(t *testing.T) {
	raw, _ := proto.Marshal(&signv1.Carrier{Routes: []string{"lab"}, Networks: map[string]string{"lab": "10.1.0.0/24"}})
	a := &Agent{state: &State{DeviceID: "dev_1", Carrier: &DeviceGrantCopy{DocumentID: "doc_c", Content: raw}}}
	b := &apiv1.ConfigBundle{CarrierRequired: true, GatewayRoutes: []*apiv1.GatewayRoute{{Name: "lab", Cidrs: []string{"10.1.0.0/24"}}}}
	if v := a.grantView(b); len(v.GetGatewayRoutes()) != 1 {
		t.Fatal("the accepted networks do not run")
	}
	b.GatewayRoutes[0].Cidrs = []string{"10.1.0.0/16"}
	if v := a.grantView(b); len(v.GetGatewayRoutes()) != 0 {
		t.Fatal("other networks of the route run without an acceptance")
	}
}

// TestDeviceGrantWithdrawWithoutNode (S-225, S-226): the withdrawal of a carrier grant by its type needs no node; its
// report waits in the state and is sent again.
func TestDeviceGrantWithdrawWithoutNode(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	raw, _ := proto.Marshal(&signv1.Carrier{Routes: []string{"lab"}})
	a.state.Carrier = &DeviceGrantCopy{DocumentID: "doc_c", Hash: []byte{1}, Content: raw, UserID: "usr_1"}
	n.stop()
	n.stop = func() {}
	err := a.SetGrant(ctx, &localv1.SetGrantRequest{DocumentId: "carrier"})
	if a.state.Carrier != nil {
		t.Fatalf("the copy stays without a node (%v)", err)
	}
	if len(a.state.GrantReports) != 1 {
		t.Fatalf("the report does not wait: %d", len(a.state.GrantReports))
	}
	if b := New(Options{Dir: dir, Log: quiet, DeadMan: -1}); b.Load() != nil || b.state.Carrier != nil || len(b.state.GrantReports) != 1 {
		t.Error("the withdrawal and its report are not in the saved state")
	}
	a.retryGrantReports(ctx) // still no node: the report keeps waiting
	if len(a.state.GrantReports) != 1 {
		t.Fatalf("the report was dropped without a node: %d", len(a.state.GrantReports))
	}
}
