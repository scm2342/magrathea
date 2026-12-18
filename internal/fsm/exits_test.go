package fsm

import (
	"context"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestExitNodes (plans/24): exit nodes and offers: the checks, the certificate networks of the exit node, the
// policy selector, the delete (the offers lose the exit node), and the undo operations.
func TestExitNodes(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	eu := &raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device}
	n.enableAll()
	g := n.group("remote")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(eu, g), nil)))

	for _, c := range []struct {
		op   any
		want string
	}{
		{&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device}, "exists"},
		{&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "EU", DeviceId: n.owner.device}, "DNS label"},
		{&raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "us", DeviceId: "dev_x"}, "no device"},
		{&raftv1.SetExitOffer{TargetKind: "user", TargetId: g.Id, Mode: "optional", KillSwitch: "default"}, "target kind"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: "grp_x", Mode: "optional", KillSwitch: "default"}, "no group"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "always", KillSwitch: "default"}, "exit mode"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "optional", KillSwitch: "default"}, "without an exit node"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "required", KillSwitch: "maybe",
			ExitNodeIds: []string{eu.Id}}, "kill switch"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "required", KillSwitch: "on",
			ExitNodeIds: []string{eu.Id, eu.Id}}, "twice"},
		{&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "required", KillSwitch: "on",
			ExitNodeIds: []string{"exn_x"}}, "no exit node"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
	}
	offer := &raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "required", KillSwitch: "default",
		ExitNodeIds: []string{eu.Id}}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(offer,
		&raftv1.SetPolicy{Text: "allow from group:remote to exit:eu-1 any\n"}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from any to exit:us any\n"}), nil)),
		"exit:us does not exist")

	nets, err := statemodel.UnsafeNetworks(ctx, n.db, n.owner.device)
	if err != nil || fmtPrefixes(nets) != fmtPrefixes(policy.PublicRanges()) { // the gate of question 496 (ADR-0090)
		t.Errorf("unsafe networks of the exit node: %v %v", nets, err)
	}

	// The undo of a changed offer is the old offer; of a new offer: clear.
	changed := &raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Mode: "optional", KillSwitch: "off",
		ExitNodeIds: []string{eu.Id}, BlockLocalNetwork: true}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(changed), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetExitOffer().GetMode() != "required" || u[0].GetSetExitOffer().GetClear() {
		t.Errorf("undo = %v", u)
	}
	// Delete: the offer loses the exit node.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteExitNode{Id: eu.Id}), nil)))
	var exits string
	if err := n.db.QueryRow(`SELECT exit_node_ids FROM exit_offers`).Scan(&exits); err != nil || exits != "" {
		t.Errorf("offer exits after the delete: %q %v", exits, err)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutExitNode().GetName() != "eu-1" {
		t.Errorf("undo of the delete = %v", u)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetExitOffer{TargetKind: "group", TargetId: g.Id, Clear: true}), nil)))
	if count(t, n.db, "exit_offers") != 0 {
		t.Error("offer not cleared")
	}
}
