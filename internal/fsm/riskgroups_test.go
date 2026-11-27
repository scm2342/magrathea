package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestRiskOfSourceGroups (F18 of the security review of 0.11.0, question 151): one admin could reach a four-eyes
// result in parts. With the gate, a membership operation with a group that is a source in the policy is high, and a
// join token for another user is high; without the gate, both are medium.
func TestRiskOfSourceGroups(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob")
	ops1 := func(o any) []*raftv1.Operation { return ops(o) }
	eng, web := n.group("eng"), n.group("web")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(eng, web,
		&raftv1.SetPolicy{Text: "allow from group:eng to group:web tcp/22\n"}), nil)))
	riskOf := func(o any) Risk {
		t.Helper()
		rv, err := Preview(ctx, n.db, n.owner.user, ops1(o), n.now)
		if err != nil {
			t.Fatal(err)
		}
		return rv.Risk
	}
	member := &raftv1.SetGroupMembers{GroupId: eng.Id, UserIds: []string{bob.user}}
	devGroups := &raftv1.SetDeviceGroups{DeviceId: bob.device, GroupIds: []string{eng.Id}}
	destOnly := &raftv1.SetDeviceGroups{DeviceId: bob.device, GroupIds: []string{web.Id}}
	token := n.token("t-bob-second", "user", bob.user, "auto", 1)
	for name, o := range map[string]any{"members": member, "device groups": devGroups, "token": token} {
		if r := riskOf(o); r >= RiskHigh {
			t.Errorf("without the gate, %s: %v", name, r)
		}
	}
	n.enableAll()
	token = n.token("t-bob-second", "user", bob.user, "auto", 1) // with the proof key of the gate
	for name, o := range map[string]any{"members": member, "device groups": devGroups, "token": token} {
		if r := riskOf(o); r != RiskHigh {
			t.Errorf("with the gate, %s: %v, want high", name, r)
		}
	}
	// A group that is only a destination: as before.
	if r := riskOf(destOnly); r >= RiskHigh {
		t.Errorf("a destination group: %v", r)
	}
}
