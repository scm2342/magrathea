package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestDisableSuspendsDevices (F34 of the security review of 0.11.0): the disable of a user suspends the active
// devices of the user; the enable makes active again only these; a device of a disabled user can not become
// active; without the feature gate, the old behavior.
func TestDisableSuspendsDevices(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob")
	// A second device of bob, which the admin suspends before the disable.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.token("t-bob2", "user", bob.user, "auto", 1)), nil)))
	var dev2 string
	mustApply(t, n.apply(n.enroll("t-bob2", "bob-phone", func(p *raftv1.EnrollDevice) { dev2 = p.DeviceId })))
	state := func(dev string) string {
		var s string
		if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, dev).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	apply := func(o any) Result { return n.apply(n.changeSet(n.owner, ops(o), nil)) }

	// Without the feature gate (an older node in the cluster): the devices stay active.
	mustApply(t, apply(&raftv1.SetUserState{UserId: bob.user, State: "disabled"}))
	if state(bob.device) != "active" {
		t.Fatal("the devices changed without the feature gate")
	}
	mustApply(t, apply(&raftv1.SetUserState{UserId: bob.user, State: "active"}))

	n.enableAll()
	mustApply(t, apply(&raftv1.SetDeviceState{DeviceId: dev2, State: "suspended"}))
	mustApply(t, apply(&raftv1.SetUserState{UserId: bob.user, State: "disabled"}))
	if state(bob.device) != "suspended" || state(dev2) != "suspended" || state(n.owner.device) != "active" {
		t.Fatalf("after the disable: %s %s %s", state(bob.device), state(dev2), state(n.owner.device))
	}
	wantReject(t, apply(&raftv1.SetDeviceState{DeviceId: bob.device, State: "active"}), "owner of device")
	mustApply(t, apply(&raftv1.SetUserState{UserId: bob.user, State: "active"}))
	if state(bob.device) != "active" || state(dev2) != "suspended" {
		t.Fatalf("after the enable: %s %s (the suspension of the admin stays)", state(bob.device), state(dev2))
	}

	// A pending device of a disabled user can not be approved.
	mustApply(t, apply(n.token("t-bob3", "user", bob.user, "approval", 1)))
	var dev3 string
	mustApply(t, n.apply(n.enroll("t-bob3", "bob-tablet", func(p *raftv1.EnrollDevice) { dev3 = p.DeviceId })))
	if state(dev3) != "pending" {
		t.Fatalf("dev3 %s", state(dev3))
	}
	mustApply(t, apply(&raftv1.SetUserState{UserId: bob.user, State: "disabled"}))
	wantReject(t, apply(&raftv1.ApproveDevice{DeviceId: dev3}), "owner of device")
}
