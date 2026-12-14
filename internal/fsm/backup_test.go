package fsm

import (
	"fmt"
	"testing"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestBackupRecipients (ADR-0046): the age recipients of the backups; an owner sets them, critical; only X25519
// recipients, 1 to 8.
func TestBackupRecipients(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	id, _ := age.GenerateHybridIdentity()
	ok := &raftv1.SetBackupRecipients{Recipients: []string{id.Recipient().String()}}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetBackupRecipients{
		SetBackupRecipients: ok}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupRecipients{Recipients: []string{"ssh-ed25519 AAAA"}}), nil)),
		"recipient")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupRecipients{}), nil)), "recipient")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(ok), nil)))
	var got string
	if err := n.db.QueryRow(`SELECT backup_recipients FROM networks`).Scan(&got); err != nil || got != id.Recipient().String() {
		t.Fatalf("recipients %q %v", got, err)
	}
	admin := n.addUser("bob", "admin")
	wantReject(t, n.apply(n.changeSet(admin, ops(ok), nil)), "role")
}

// TestOwnerApproval (plan 44 §3.2, questions 331 and 371): SetBackupRecipients has the approver role owner. With two
// or more active owners, the second approver must be an owner: the approval of an admin is refused. With one owner,
// four-eyes stays the floor (an admin approves). Break-glass replaces the second owner. Without the gate
// check/owner-approval, the rule of plans/19 stays (an old voter applies it so).
func TestOwnerApproval(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	recipients := ops(&raftv1.SetBackupRecipients{Recipients: []string{id.Recipient().String()}})
	approve := raftv1.Approval_DECISION_APPROVE
	setup := func(gate bool, edit func(*fixture), roles ...string) (*adminNet, []party) {
		n := newAdminNetWith(t, edit)
		if gate {
			n.enableAll()
		}
		var users []party
		list := ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"})
		for i, r := range roles {
			u := n.addUser(fmt.Sprintf("u%d", i), r)
			users = append(users, u)
			list = append(list, ops(&raftv1.SetUserState{UserId: u.user, State: "active"})...)
		}
		mustApply(t, n.apply(n.changeSet(n.owner, list, nil)))
		return n, users
	}

	// Two owners and an admin: the admin can not be the second approver; the second owner can.
	n, u := setup(true, nil, "owner", "admin")
	bob, carol := u[0], u[1]
	// S-148, S-149 (SR-2026-12-05b): the role owner, the state of an owner and the cancel of the recipients have the
	// approver role owner; the cancel of a target does not.
	dave := n.addUser("dave")
	for _, c := range []struct {
		op   any
		want bool
	}{
		{&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"owner"}}, true},
		{&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"admin"}}, true},
		{&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"admin"}}, false},
		{&raftv1.SetUserState{UserId: bob.user, State: "disabled"}, true},
		{&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "eve", DisplayName: "eve", Roles: []string{"owner"}}, true},
		{&raftv1.CancelBackupTarget{Id: BackupRecipientsID}, true},
	} {
		rv, err := Preview(t.Context(), n.db, n.owner.user, ops(c.op), n.now)
		if err != nil {
			if c.want { // the cancel of nothing is refused; the rule is checked before the operations
				continue
			}
			t.Fatalf("preview %T: %v", c.op, err)
		}
		if rv.SecondOwner != c.want {
			t.Errorf("the owner rule of %T %+v: %v, want %v", c.op, c.op, rv.SecondOwner, c.want)
		}
	}
	pdata, pid := n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: dave.user, Roles: []string{"owner"}}), v2{stepUp: true})
	mustApply(t, n.apply(pdata))
	wantReject(t, n.apply(n.decide(carol, pid, approve, true, n.now)), "needs a second owner")

	rv, err := Preview(t.Context(), n.db, n.owner.user, recipients, n.now)
	if err != nil || !rv.SecondOwner {
		t.Fatalf("preview: %+v %v", rv, err)
	}
	data, cid := n.propose(n.owner, recipients, v2{stepUp: true})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(carol, cid, approve, true, n.now)), "needs a second owner")
	if n.state(cid) != "proposed" {
		t.Fatalf("after the admin: %s", n.state(cid))
	}
	mustApply(t, n.apply(n.decide(bob, cid, approve, true, n.now)))
	if n.state(cid) != "applied" {
		t.Fatalf("after the second owner: %s", n.state(cid))
	}
	// Another operation in the same change set: the strictest approver role (owner) applies.
	data, cid = n.propose(n.owner, append(ops(n.group("g1")), recipients...), v2{stepUp: true})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(carol, cid, approve, true, n.now)), "needs a second owner")
	// A change without the owner rule: the admin is a second approver (plans/19).
	rv, err = Preview(t.Context(), n.db, n.owner.user, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), n.now)
	if err != nil || rv.SecondOwner {
		t.Fatalf("preview of another change: %+v %v", rv, err)
	}

	// One owner and an admin: four-eyes stays the floor; the admin approves.
	n, u = setup(true, nil, "admin")
	data, cid = n.propose(n.owner, recipients, v2{stepUp: true})
	mustApply(t, n.apply(data))
	if n.state(cid) != "proposed" {
		t.Fatalf("one owner, alone: %s", n.state(cid))
	}
	mustApply(t, n.apply(n.decide(u[0], cid, approve, true, n.now)))
	if n.state(cid) != "applied" {
		t.Fatalf("one owner and an admin: %s", n.state(cid))
	}

	// Break-glass (ADR-0035) replaces the second owner.
	n, _ = setup(true, func(f *fixture) { f.withRoot() }, "owner", "admin")
	data, cid = n.propose(n.owner, recipients, v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decideRoot(n.owner, cid, n.f.root, nil)))
	if n.state(cid) != "applied" {
		t.Fatalf("break-glass: %s", n.state(cid))
	}

	// Without the gate: the rule of plans/19 (an old voter applies the approval of the admin; an old voter accepts only
	// X25519 recipients).
	n, u = setup(false, nil, "owner", "admin")
	classic, _ := age.GenerateX25519Identity() //nolint:staticcheck // an older voter
	data, cid = n.propose(n.owner, ops(&raftv1.SetBackupRecipients{Recipients: []string{classic.Recipient().String()}}),
		v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(u[1], cid, approve, true, n.now)))
	if n.state(cid) != "applied" {
		t.Fatalf("without the gate: %s", n.state(cid))
	}
}

// TestBackupRecipientsPostQuantum (question 457): age 1.4 deprecates X25519 recipients (not post-quantum). With the
// gate check/pq-backup, a new setting has only post-quantum recipients (age1pq1…); without it (an older server node),
// only X25519 recipients, as before.
func TestBackupRecipientsPostQuantum(t *testing.T) {
	classic, _ := age.GenerateX25519Identity() //nolint:staticcheck // the refused kind
	pq, _ := age.GenerateHybridIdentity()
	set := func(rs ...string) []*raftv1.Operation { return ops(&raftv1.SetBackupRecipients{Recipients: rs}) }

	n := newAdminNet(t)
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, set(classic.Recipient().String()), nil)), "post-quantum")
	wantReject(t, n.apply(n.changeSet(n.owner, set(pq.Recipient().String(), classic.Recipient().String()), nil)), "post-quantum")
	mustApply(t, n.apply(n.changeSet(n.owner, set(pq.Recipient().String()), nil)))

	old := newAdminNet(t) // without the gate: as a node of an older release
	wantReject(t, old.apply(old.changeSet(old.owner, set(pq.Recipient().String()), nil)), "X25519")
	// S-320 (SR-2026-12-14): the refusal names the gate that the post-quantum recipients need.
	wantReject(t, old.apply(old.changeSet(old.owner, set(pq.Recipient().String()), nil)), "check/pq-backup")
	mustApply(t, old.apply(old.changeSet(old.owner, set(classic.Recipient().String()), nil)))
}
