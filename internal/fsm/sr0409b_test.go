package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// The tests of the findings of SR-2026-12-09b (plan 30).

// lapsedOwnerNet is a network with two owners; the attestation role:owner is required, and the second owner lapsed
// at the step after its grace period.
func lapsedOwnerNet(t *testing.T) (*adminNet, party) {
	t.Helper()
	n := newAdminNet(t)
	n.enableAll()
	owner2 := n.addUser("owner2", "owner")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: owner2.user, State: "active"}), nil)))
	id := newID(t, ids.Document, n.f.now)
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole, Title: "Owners", Text: "Keep the root key.",
		Target: "role:owner", Required: true, GraceMs: 86400_000}), owner2); st != "applied" {
		t.Fatalf("the attestation: %s", st)
	}
	hash := n.docHash(id)
	n.now += 1000
	mustApply(t, n.apply(n.consent(n.owner, id, hash, "accept", n.now, nil)))
	hour := int64(3600_000)
	n.now = n.now - n.now%hour + 25*hour
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(owner2); len(r) != 0 {
		t.Fatalf("owner2 did not lapse: %v", r)
	}
	return n, owner2
}

// TestS216OwnerRuleHeldRoles: the owner rule counts the role that a user holds, also a lapsed one (S-148 again).
func TestS216OwnerRuleHeldRoles(t *testing.T) {
	n, owner2 := lapsedOwnerNet(t)
	tx := mustTx(t, n.db)
	for _, op := range append(ops(&raftv1.SetUserRoles{UserId: owner2.user}), ops(&raftv1.SetUserState{UserId: owner2.user,
		State: "disabled"})...) {
		if on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), op); err != nil || !on {
			t.Errorf("%v: an owner operation %v %v", op, on, err)
		}
	}
}

// TestS222DebugQueryActingRole: the state machine refuses a debug query of a debugger whose role lapsed (one node can
// not pass the role check of the server).
func TestS222DebugQueryActingRole(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	dave := n.addUser("dave", RoleDebugger)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: dave.user, State: "active"}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole,
		Title: "Debuggers", Text: "Read only what the case needs.", Target: "role:debugger", Required: true,
		GraceMs: 86400_000}), nil)))
	hour := int64(3600_000)
	n.now = n.now - n.now%hour + 25*hour
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(dave); len(r) != 0 {
		t.Fatalf("dave did not lapse: %v", r)
	}
	sess := n.session(func(s *signv1.Session) { s.UserId, s.DeviceId = dave.user, dave.device }, nil)
	wantReject(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), n.owner.device, "state", "", sess)),
		"not an active user with the role debugger")
}
