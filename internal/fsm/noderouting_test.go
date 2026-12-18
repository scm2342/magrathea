package fsm

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestNodeRouting (plan 27, ADR-0038): a server node as a gateway and as an exit node: the gate, the risk class
// critical, the model, the unsafe networks of the node, the undo; with the gate off, the compiler ignores them.
func TestNodeRouting(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	var node string
	if err := n.db.QueryRow(`SELECT id FROM nodes LIMIT 1`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	gate := &raftv1.SetNodeRouting{Enabled: true}
	n.enableAll()
	route := n.route("office", []string{"192.168.2.0/24"})
	route.Gateways = []*raftv1.RouteGateway{{NodeId: node, Weight: 1}}
	exit := &raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", NodeId: node}
	// The gate is off.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(route), nil)), "off in this network")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(exit), nil)), "off in this network")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(gate), n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "ADR-0038") {
		t.Fatalf("gate: %v %q %v", rv.Risk, rv.Warnings, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(gate), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetNodeRouting().GetEnabled() {
		t.Errorf("undo of the gate: %v", u)
	}
	// Exactly one host in a gateway and in an exit node.
	both := n.route("lab", []string{"10.1.0.0/24"})
	both.Gateways = []*raftv1.RouteGateway{{NodeId: node, DeviceId: n.owner.device, Weight: 1}}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(both), nil)), "exactly one")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "x"}), nil)),
		"exactly one")
	for _, op := range []*raftv1.Operation{ops(route)[0], ops(exit)[0]} {
		rv, err := Preview(ctx, n.db, n.owner.user, []*raftv1.Operation{op}, n.f.now.UnixMilli())
		if err != nil || rv.Risk != RiskCritical || !strings.Contains(strings.Join(rv.Warnings, "\n"), "(a CA host)") {
			t.Errorf("%v: risk %v, warnings %q, %v", op, rv.Risk, rv.Warnings, err)
		}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(route, exit), nil)))
	if u := n.lastUndo(); len(u) != 2 {
		t.Errorf("undo: %v", u)
	}
	before, err := routeBefore(ctx, n.db, route.Id)
	if err != nil || len(before.GetGateways()) != 1 || before.GetGateways()[0].GetNodeId() != node {
		t.Errorf("routeBefore: %v %v", before, err)
	}
	if e, err := exitNodeBefore(ctx, n.db, exit.Id); err != nil || e.GetNodeId() != node || e.GetDeviceId() != "" {
		t.Errorf("exitNodeBefore: %v %v", e, err)
	}
	// The model: the node is the gateway and the exit node; its certificate has the networks.
	unsafe, err := statemodel.NodeUnsafeNetworks(ctx, n.db, node)
	// With the gate of question 496 (the test has all gates): the public ranges, not 0.0.0.0/0 (ADR-0090).
	want := append(policy.PublicRanges(), netip.MustParsePrefix("192.168.2.0/24"))
	if err != nil || !slices.Equal(unsafe, statemodel.SortPrefixes(want)) {
		t.Errorf("unsafe networks of the node: %v %v", unsafe, err)
	}
	c, err := compileState(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil {
		t.Fatal(err)
	}
	gw := false
	for _, rt := range c.model.Routes {
		for _, g := range rt.Gateways {
			gw = gw || (rt.Name == "office" && g.HostID == node)
		}
	}
	if !gw || len(c.model.Exits) != 1 || c.model.Exits[0].HostID != node {
		t.Errorf("model: routes %v, exits %v", c.model.Routes, c.model.Exits)
	}
	// The gate off: the routes stay, but the model has the node no more.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRouting{}), nil)))
	if unsafe, err := statemodel.NodeUnsafeNetworks(ctx, n.db, node); err != nil || len(unsafe) != 0 {
		t.Errorf("unsafe networks with the gate off: %v %v", unsafe, err)
	}
	if exits, err := statemodel.Exits(ctx, n.db, n.f.payload.GetNetworkId()); err != nil || len(exits) != 0 {
		t.Errorf("exits with the gate off: %v %v", exits, err)
	}
}
