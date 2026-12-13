package fsm

import (
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// The tests of the findings of SR-2026-12-13 (plan 30).

// proposeEdit is proposeBare (version 2, without approvals) with a change of the change set before the signature.
func (n *adminNet) proposeEdit(author party, list []*raftv1.Operation, edit func(*raftv1.ChangeSet)) []byte {
	n.t.Helper()
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(n.changeSetV2(author, list, v2{editCS: edit}), env); err != nil {
		n.t.Fatal(err)
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(env.GetPayload(), p); err != nil {
		n.t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: p.GetChangeSet(), TimeMs: p.GetTimeMs()})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 2, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: author.user})
	return data
}

// TestS280ProposalLimits: a user (here without a role) has at most maxUserProposals open proposals on the current
// revision, and a change set expires after at most maxChangeSetLife. Before the fix both were without a limit.
func TestS280ProposalLimits(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	m := n.addUser("mallory")
	rename := func(i int) []*raftv1.Operation {
		return ops(&raftv1.RenameDevice{DeviceId: m.device, Name: fmt.Sprintf("m%d", i)})
	}
	for i := range maxUserProposals {
		mustApply(t, n.apply(n.proposeEdit(m, rename(i), func(c *raftv1.ChangeSet) { c.Origin = "mcp: x" })))
	}
	wantReject(t, n.apply(n.proposeEdit(m, rename(99), nil)), "open proposals")
	// Another user is not limited by the proposals of mallory.
	mustApply(t, n.apply(n.proposeEdit(n.owner, ops(n.group("ok")), nil)))
	// The expiry: at most maxChangeSetLife after the creation.
	year := int64(365 * 86400_000)
	wantReject(t, n.apply(n.proposeEdit(n.owner, ops(n.group("late")), func(c *raftv1.ChangeSet) {
		c.ExpiresMs = c.GetCreatedMs() + year
	})), "expires")
}

// TestS282EnableUserWithRole: the enable of a user with a role is high (four-eyes), as the disable; before the fix it
// was medium, and one admin gave a disabled admin the access back alone. A user without a role stays medium.
func TestS282EnableUserWithRole(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob, carol := n.addUser("bob", "admin"), n.addUser("carol")
	for _, c := range []struct {
		name string
		user string
		want Risk
	}{
		{"an admin", bob.user, RiskHigh},
		{"a user without a role", carol.user, RiskMedium},
	} {
		rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetUserState{UserId: c.user, State: "active"}), n.now)
		if err != nil {
			t.Fatal(err)
		}
		if rv.Risk != c.want {
			t.Errorf("enable %s: risk %v, want %v", c.name, rv.Risk, c.want)
		}
	}
}
