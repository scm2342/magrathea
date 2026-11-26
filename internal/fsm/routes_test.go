package fsm

import (
	"context"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// enableAll reports the features of this binary for the node: the operations after release 0.6 are enabled.
func (n *adminNet) enableAll() {
	n.t.Helper()
	node := n.f.manifest.GetNodes()[0].GetId()
	mustApply(n.t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.7.0",
		Features: Features()})))
}

func (n *adminNet) route(name string, cidrs []string, gateways ...string) *raftv1.PutRoute {
	r := &raftv1.PutRoute{Id: newID(n.t, ids.Route, n.f.now), Name: name, Cidrs: cidrs}
	for _, g := range gateways {
		r.Gateways = append(r.Gateways, &raftv1.RouteGateway{DeviceId: g, Weight: 1})
	}
	return r
}

// TestRoutes: routes to site networks (plans/24): the checks, the feature gate, the roles, the policy selector,
// the model and the undo operations.
func TestRoutes(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	gw := n.owner.device
	office := n.route("office", []string{"192.168.10.0/24", "fd10::/64"}, gw)

	// Before all nodes report release 0.7: rejected.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(office), nil)), "needs a newer Magrathea")
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(office), nil)))

	for _, c := range []struct {
		r    *raftv1.PutRoute
		want string
	}{
		{n.route("Office", []string{"10.1.0.0/24"}), "DNS label"},
		{n.route("lab", nil), "0 networks"},
		{n.route("lab", []string{"10.1.0.1/24"}), "host bits are set (use 10.1.0.0/24)"},
		{n.route("lab", []string{"0.0.0.0/0"}), "exit node"},
		{n.route("lab", []string{"127.0.0.0/8"}), "not a unicast site network"},
		{n.route("lab", []string{"fe80::/64"}), "not a unicast site network"},
		{n.route("lab", []string{"10.1.0.0/16", "10.1.2.0/24"}), "overlap"},
		{n.route("lab", []string{"192.168.10.128/25"}), "of the route office"},
		{n.route("office", []string{"10.9.0.0/24"}), "a route \"office\" exists"},
		{n.route("lab", []string{n.f.payload.GetCidr4()}), "overlay network"},
		{n.route("lab", []string{"10.1.0.0/24"}, "dev_unknown"), "no device"},
		{n.route("lab", []string{"10.1.0.0/24"}, gw, gw), "twice"},
		{&raftv1.PutRoute{Id: newID(t, ids.Route, n.f.now), Name: "lab", Cidrs: []string{"10.1.0.0/24"},
			Gateways: []*raftv1.RouteGateway{{DeviceId: gw}}}, "weight 0"},
		{&raftv1.PutRoute{Id: "grp_x", Name: "lab", Cidrs: []string{"10.1.0.0/24"}}, "route ID"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.r), nil)), c.want)
	}
	plain := n.addUser("pat")
	wantReject(t, n.apply(n.changeSet(plain, ops(n.route("lab", []string{"10.1.0.0/24"})), nil)), "PutRoute needs")

	// The policy can name the route; an unknown route is a typing error.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to route:office tcp/443\n"}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to route:lab tcp/443\n"}), nil)),
		"route:lab does not exist")

	// The model: the networks in the certificate of the gateway, sorted.
	m, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "home.internal", statemodel.CanonicalAPIPort)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Routes) != 1 || len(m.Routes[0].Gateways) != 1 || m.Routes[0].Gateways[0].HostID != gw {
		t.Fatalf("routes = %+v", m.Routes)
	}
	for _, h := range m.Hosts {
		if h.ID == gw && fmtPrefixes(h.UnsafeNetworks) != "192.168.10.0/24 fd10::/64" {
			t.Errorf("unsafe networks of the gateway = %v", h.UnsafeNetworks)
		}
	}

	// Change (no gateway, routed) and delete, with the undo operations.
	changed := n.route("office", []string{"192.168.10.0/24"})
	changed.Id, changed.Routed = office.Id, true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(changed), nil)))
	undo := n.lastUndo()
	if len(undo) != 1 || len(undo[0].GetPutRoute().GetGateways()) != 1 || undo[0].GetPutRoute().GetRouted() {
		t.Errorf("undo of the change = %v", undo)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteRoute{Id: office.Id}), nil)))
	if undo := n.lastUndo(); len(undo) != 1 || undo[0].GetPutRoute().GetName() != "office" {
		t.Errorf("undo of the delete = %v", undo)
	}
	if count(t, n.db, "routes") != 0 || count(t, n.db, "route_gateways") != 0 {
		t.Error("route not deleted")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteRoute{Id: office.Id}), nil)), "no route")
}

func fmtPrefixes[T interface{ String() string }](ps []T) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

// TestRouteRisk: a route change is high (question 103).
func TestRouteRisk(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	rv, err := Preview(context.Background(), n.db, n.owner.user, ops(n.route("office", []string{"192.168.10.0/24"},
		n.owner.device)), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if rv.Risk != RiskHigh {
		t.Errorf("risk = %v, want high", rv.Risk)
	}
	if len(rv.Effects.Certs) != 1 || rv.Effects.Certs[0] != n.owner.device {
		t.Errorf("certs = %v: the certificate of the gateway changes", rv.Effects.Certs)
	}
}

// TestRoutePolicyGate: a policy with route: needs PutRoute on all nodes, because release 0.6 rejects it.
func TestRoutePolicyGate(t *testing.T) {
	n := newAdminNet(t)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to route:office tcp/443\n"}), nil)),
		"route: needs a newer Magrathea")
}

// TestRouteWarnings: the review names a gateway that is a device of a user, the site connections with the groups of
// the gateway (question 102), and the new warnings of the compiler.
func TestRouteWarnings(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	r := n.route("office", []string{"192.168.10.0/24"}, n.owner.device)
	r.SiteConnections = true
	rv, err := Preview(context.Background(), n.db, n.owner.user, ops(r,
		&raftv1.SetPolicy{Text: "allow from any to route:office tcp/443\n"}), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rv.Warnings, "\n")
	for _, want := range []string{"new connections from 192.168.10.0/24 into the overlay pass the gateway",
		"is a device of the user", "mg:member"} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings without %q:\n%s", want, all)
		}
	}
	// A route without a gateway: the compiler warns, and the review shows it.
	rv, err = Preview(context.Background(), n.db, n.owner.user, ops(n.route("lab", []string{"10.1.0.0/24"}),
		&raftv1.SetPolicy{Text: "allow from any to route:lab tcp/443\n"}), n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "policy line 1: route lab has no gateway") {
		t.Errorf("warnings: %q", rv.Warnings)
	}
}

// TestNodePolicy (question 116): node: needs the feature of all nodes; the node must exist; a grant on a server node
// has the risk class high and a warning, also from any; a rule only from a node is medium.
func TestNodePolicy(t *testing.T) {
	n := newAdminNet(t)
	var node string
	if err := n.db.QueryRow(`SELECT name FROM nodes LIMIT 1`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	var login string
	if err := n.db.QueryRow(`SELECT login FROM users WHERE id = ?`, n.owner.user).Scan(&login); err != nil {
		t.Fatal(err)
	}
	set := func(text string) []*raftv1.Operation { return ops(&raftv1.SetPolicy{Text: text}) }
	wantReject(t, n.apply(n.changeSet(n.owner, set("allow from any to node:"+node+" tcp/443\n"), nil)),
		"node: needs a newer Magrathea")
	// Before all nodes have the feature, no server node rule: the nodes must agree on the risk class (approvals).
	if rv, err := Preview(context.Background(), n.db, n.owner.user, set("allow from user:"+login+" to any tcp/443\n"),
		n.f.now.UnixMilli()); err != nil || len(rv.Warnings) != 0 { // the warning and the risk rule come together
		t.Errorf("before the feature: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, set("allow from any to node:nope tcp/443\n"), nil)),
		"node:nope does not exist")
	for _, text := range []string{"allow from any to node:" + node + " tcp/443\n", "allow from user:" + login + " to any tcp/443\n"} {
		rv, err := Preview(context.Background(), n.db, n.owner.user, set(text), n.f.now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		if rv.Risk != RiskHigh || !strings.Contains(strings.Join(rv.Warnings, "\n"),
			"server node "+node+" (a CA host) accepts group:") {
			t.Errorf("%q: risk %v, warnings %q", text, rv.Risk, rv.Warnings)
		}
	}
	rv, err := Preview(context.Background(), n.db, n.owner.user, set("allow from node:"+node+" to user:"+login+" tcp/22\n"),
		n.f.now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if rv.Risk != RiskMedium || len(rv.Warnings) != 0 {
		t.Errorf("from the node: risk %v, warnings %q", rv.Risk, rv.Warnings)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, set("allow from any to node:"+node+" tcp/443\n"), nil)))
}
