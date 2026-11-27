package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestDecisionRoles (F17 of the security review of 0.11.0): with the feature gate, a decision on the change set of
// another user needs the role owner or admin (the roles that count as approvers), and a rejection of risk medium
// or higher needs a step-up. The author can withdraw the own proposal. Without the gate, the old result.
func TestDecisionRoles(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	dave := n.addUser("dave", "approver")
	var active []any
	for _, u := range []party{n.owner, bob, carol, dave} {
		active = append(active, &raftv1.SetUserState{UserId: u.user, State: "active"})
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(active...), nil)))
	approve, rejectD := raftv1.Approval_DECISION_APPROVE, raftv1.Approval_DECISION_REJECT
	high := func() string { // the disable of a user: risk high, waits for the second admin
		data, id := n.propose(n.owner, ops(&raftv1.SetUserState{UserId: dave.user, State: "disabled"}), v2{stepUp: true})
		mustApply(t, n.apply(data))
		if n.state(id) != "proposed" {
			t.Fatalf("proposal: %s", n.state(id))
		}
		return id
	}

	// Without the gate: carol (no role) can reject.
	id := high()
	mustApply(t, n.apply(n.decide(carol, id, rejectD, false, n.now)))
	if n.state(id) != "rejected" {
		t.Fatalf("without the gate: %s", n.state(id))
	}

	n.enableAll()
	id = high()
	wantReject(t, n.apply(n.decide(carol, id, rejectD, true, n.now)), "owner or admin")
	wantReject(t, n.apply(n.decide(carol, id, approve, true, n.now)), "owner or admin")
	wantReject(t, n.apply(n.decide(dave, id, rejectD, true, n.now)), "owner or admin")
	wantReject(t, n.apply(n.decide(bob, id, rejectD, false, n.now)), "step-up")
	mustApply(t, n.apply(n.decide(bob, id, rejectD, true, n.now)))
	if n.state(id) != "rejected" {
		t.Fatalf("rejected by bob: %s", n.state(id))
	}

	// The author withdraws the own proposal without a step-up, also without a role (carol renames her device: a
	// proposal without approvals waits for her approval).
	data, id := n.proposeBare(carol, ops(&raftv1.RenameDevice{DeviceId: carol.device, Name: "carol-laptop"}), 2,
		"mcp: test")
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" {
		t.Fatalf("proposal of carol: %s", n.state(id))
	}
	wantReject(t, n.apply(n.decide(dave, id, rejectD, true, n.now)), "owner or admin")
	mustApply(t, n.apply(n.decide(carol, id, rejectD, false, n.now)))
	if n.state(id) != "rejected" {
		t.Fatalf("withdrawn by carol: %s", n.state(id))
	}
}
