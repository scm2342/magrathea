package fsm

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/passkeytest"
	"google.golang.org/protobuf/proto"
)

// approvalsNet is a network with the gate, an offline root, and the active users: the owner, a second owner u0,
// the admins u1 and u2, and u3 without a role.
func approvalsNet(t *testing.T) (*adminNet, []party) {
	t.Helper()
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	var users []party
	list := ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"})
	for i, r := range []string{"owner", "admin", "admin", ""} {
		var roles []string
		if r != "" {
			roles = []string{r}
		}
		u := n.addUser(fmt.Sprintf("u%d", i), roles...)
		users = append(users, u)
		list = append(list, ops(&raftv1.SetUserState{UserId: u.user, State: "active"})...)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, list, nil)))
	if _, err := n.db.Exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`); err != nil {
		t.Fatal(err)
	}
	return n, users
}

// table is the floor with approvers for high and critical.
func tableWith(approvers uint32, role string) *raftv1.ApprovalRequirements {
	t := FloorTable()
	for _, r := range []Risk{RiskHigh, RiskCritical} {
		q := ClassRequirement(t, r)
		q.Approvers, q.ApproverRole = approvers, role
	}
	return t
}

func (n *adminNet) table() *raftv1.ApprovalRequirements {
	n.t.Helper()
	t, err := ApprovalTable(ctx, n.db, n.netID())
	if err != nil {
		n.t.Fatal(err)
	}
	return t
}

// approveAll proposes ops by the owner and lets the others approve one by one; it returns the state.
func (n *adminNet) approveAll(list []*raftv1.Operation, by ...party) string {
	n.t.Helper()
	data, id := n.propose(n.owner, list, v2{stepUp: true})
	mustApply(n.t, n.apply(data))
	for _, p := range by {
		if n.state(id) != "proposed" {
			break
		}
		mustApply(n.t, n.apply(n.decide(p, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	}
	return n.state(id)
}

// TestApprovalRequirements (plan 50, ADR-0079): a stronger table applies at once and makes a class need more
// approvers; the guards refuse a table and a change of the users that the network can not satisfy; a lowering
// waits for the time of the voters, and one admin alone cancels it; break-glass applies a lowering at once.
func TestApprovalRequirements(t *testing.T) {
	n, u := approvalsNet(t)
	owner2, bob, carol, dave := u[0], u[1], u[2], u[3]
	set := func(tb *raftv1.ApprovalRequirements) []*raftv1.Operation {
		return ops(&raftv1.SetApprovalRequirements{Requirements: tb})
	}

	// The values: not weaker than the floor, a higher class not weaker than a lower one, the waiting time.
	for _, c := range []struct {
		edit func(*raftv1.ApprovalRequirements)
		want string
	}{
		{func(t *raftv1.ApprovalRequirements) { t.High.StepUp = StepUpNone }, "weaker than the rules"},
		{func(t *raftv1.ApprovalRequirements) { t.Medium.Approvers = 2 }, "weaker than the class below"},
		{func(t *raftv1.ApprovalRequirements) { t.WaitingMs = 3600_000 }, "waiting time"},
		{func(t *raftv1.ApprovalRequirements) { t.Critical.Approvers = 3 }, "at most 2"},
		{func(t *raftv1.ApprovalRequirements) { t.Low.StepUp = "pin" }, "step-up"},
	} {
		tb := FloorTable()
		c.edit(tb)
		_, err := Preview(ctx, n.db, n.owner.user, set(tb), n.now)
		var pe *PreviewError
		if !errors.As(err, &pe) || !strings.Contains(pe.Reason, c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
	}
	// Only an owner sets the table.
	if _, err := Preview(ctx, n.db, bob.user, set(tableWith(2, ApproverAdminOrOwner)), n.now); err == nil {
		t.Error("an admin set the table")
	}
	// The guard: three owners and admins more than the author are not there for the role owner.
	// The review says why; the change set waits, also with the approvals; only break-glass applies it.
	gv, err := Preview(ctx, n.db, n.owner.user, set(tableWith(2, ApproverOwner)), n.now)
	if err != nil || !strings.Contains(gv.Guard, "can not be met") {
		t.Fatalf("a table that the network can not satisfy: %+v %v", gv, err)
	}
	if s := n.approveAll(set(tableWith(2, ApproverOwner)), bob, owner2, carol); s != "proposed" {
		t.Fatalf("a table that the network can not satisfy, with the approvals: %s", s)
	}
	wantReject(t, n.apply(n.changeSetV2(n.owner, set(tableWith(2, ApproverOwner)), v2{stepUp: true,
		approvers: []party{n.owner, bob, owner2}})), "can not be met")

	// The way up: critical under the table of before (a second person), at once.
	rv, err := Preview(ctx, n.db, n.owner.user, set(tableWith(2, ApproverAdminOrOwner)), n.now)
	if err != nil || rv.Risk != RiskCritical || rv.Needs != "step-up + a second owner or admin" {
		t.Fatalf("preview of the way up: %+v %v", rv, err)
	}
	if s := n.approveAll(set(tableWith(2, ApproverAdminOrOwner)), bob); s != "applied" {
		t.Fatalf("the way up: %s", s)
	}
	if got := ClassRequirement(n.table(), RiskHigh).GetApprovers(); got != 2 {
		t.Fatalf("high needs %d approvers", got)
	}
	// Now a high change needs two more persons.
	disable := ops(&raftv1.SetUserState{UserId: dave.user, State: "disabled"})
	if rv, err := Preview(ctx, n.db, n.owner.user, disable, n.now); err != nil || rv.Needs != "step-up + two more owners or admins" {
		t.Fatalf("the review of a high change: %+v %v", rv, err)
	}
	data, id := n.propose(n.owner, disable, v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(bob, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if n.state(id) != "proposed" {
		t.Fatalf("a high change with one more person: %s", n.state(id))
	}
	mustApply(t, n.apply(n.decide(carol, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("a high change with two more persons: %s", n.state(id))
	}

	// The guard on the users: with four owners and admins, one can go; then no more.
	if _, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetUserRoles{UserId: carol.user}), n.now); err != nil {
		t.Fatalf("the role change of the fourth person: %v", err)
	}
	if s := n.approveAll(ops(&raftv1.SetUserRoles{UserId: carol.user}), bob, owner2); s != "applied" {
		t.Fatalf("the role change of the fourth person: %s", s)
	}
	gv, err = Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetUserRoles{UserId: bob.user}), n.now)
	if err != nil || !strings.Contains(gv.Guard, "can not be met") {
		t.Fatalf("the role change of the third person: %+v %v", gv, err)
	}
	data, id = n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	for _, p := range []party{bob, owner2} {
		mustApply(t, n.apply(n.decide(p, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	}
	if n.state(id) != "proposed" {
		t.Fatalf("the role change of the third person with the approvals: %s", n.state(id))
	}

	// The way down waits; the notice; one admin alone cancels it (the floor of medium, also under a stronger table).
	if s := n.approveAll(set(FloorTable()), bob, owner2); s != "applied" {
		t.Fatalf("the lowering: %s", s)
	}
	if low, _, _, err := PendingLowering(ctx, n.db, n.netID()); err != nil || low == nil {
		t.Fatalf("no lowering waits: %v", err)
	}
	if got := ClassRequirement(n.table(), RiskHigh).GetApprovers(); got != 2 || n.events(EventApprovalsLoweringPending) != 1 {
		t.Fatalf("the lowering applied at once (%d approvers), or no notice", got)
	}
	rv, err = Preview(ctx, n.db, bob.user, ops(&raftv1.CancelApprovalLowering{}), n.now)
	if err != nil || rv.Risk != RiskMedium || rv.Needs != "step-up" {
		t.Fatalf("the review of the cancel: %+v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSetV2(bob, ops(&raftv1.CancelApprovalLowering{}), v2{stepUp: true})))
	if low, _, _, _ := PendingLowering(ctx, n.db, n.netID()); low != nil || n.events(EventApprovalsLoweringCancelled) != 1 {
		t.Fatal("the cancel did not end the lowering")
	}

	// Again; it applies at the time of the voters after the waiting time, not before.
	if s := n.approveAll(set(FloorTable()), bob, owner2); s != "applied" {
		t.Fatalf("the second lowering: %s", s)
	}
	mustApply(t, n.apply(n.backupStep(n.now+71*3600_000)))
	if got := ClassRequirement(n.table(), RiskHigh).GetApprovers(); got != 2 {
		t.Fatal("the lowering applied before the waiting time")
	}
	mustApply(t, n.apply(n.backupStep(n.now+73*3600_000)))
	if got := ClassRequirement(n.table(), RiskHigh).GetApprovers(); got != 1 || n.events(EventApprovalsLoweringActive) != 1 {
		t.Fatalf("after the waiting time: %d approvers", got)
	}

	// Break-glass (question 400): the offline root replaces the approvers and the waiting time.
	if s := n.approveAll(set(tableWith(2, ApproverAdminOrOwner)), bob); s != "applied" {
		t.Fatalf("the way up again: %s", s)
	}
	data, id = n.propose(n.owner, set(FloorTable()), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decideRoot(n.owner, id, n.f.root, nil)))
	if got := ClassRequirement(n.table(), RiskHigh).GetApprovers(); n.state(id) != "applied" || got != 1 {
		t.Fatalf("break-glass: %s, %d approvers", n.state(id), got)
	}

	// The role owner at the floor value (one approver): with two owners, the approval of an admin is not enough.
	if s := n.approveAll(set(tableWith(1, ApproverOwner)), bob); s != "applied" {
		t.Fatalf("the role owner: %s", s)
	}
	data, id = n.propose(n.owner, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(bob, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if n.state(id) != "proposed" {
		t.Fatalf("a high change with the approval of an admin: %s", n.state(id))
	}
	mustApply(t, n.apply(n.decide(owner2, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("a high change with the approval of the second owner: %s", n.state(id))
	}
}

// TestApprovalRequirementsGate: without the gate, operation 88 waits for the nodes, and the step-up settings keep their
// meaning of before (no waiting).
func TestApprovalRequirementsGate(t *testing.T) {
	n := newAdminNet(t)
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetApprovalRequirements{Requirements: FloorTable()}),
		v2{stepUp: true, effects: make([]byte, 32)})), "newer Magrathea")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetStepUpEachChange{Enabled: true}), v2{stepUp: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetStepUpEachChange{}), v2{stepUp: true, sessionForCS: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("web")), v2{stepUp: true})))
	if got := ClassRequirement(n.table(), RiskLow).GetStepUp(); got != StepUpNone {
		t.Errorf("low step-up %s", got)
	}
}

// TestLegacyTable: the step-up settings give the table of plans/19 with their step-up parts.
func TestLegacyTable(t *testing.T) {
	tb := legacyTable(StepUpWebAuthnHigh, true)
	for _, c := range []struct {
		r    Risk
		want string
	}{{RiskLow, StepUpEachChange}, {RiskMedium, StepUpEachChange}, {RiskHigh, StepUpPasskey}, {RiskCritical, StepUpPasskey}} {
		if got := ClassRequirement(tb, c.r); got.GetStepUp() != c.want || got.GetApproverStepUp() != c.want {
			t.Errorf("%v: %v", c.r, got)
		}
	}
	if err := checkTable(tb); err != nil {
		t.Error(err)
	}
	if !proto.Equal(legacyTable(StepUpAny, false), FloorTable()) {
		t.Error("the default settings are not the floor")
	}
}

// TestSettleWithoutApprovalsGate (S-167): without the gate check/approval-requirements, settle gives the results of
// release 0.37, so that the replicas of a cluster in an upgrade do not diverge.
func TestSettleWithoutApprovalsGate(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	var fs []string
	for _, f := range Features() {
		if f != featureApprovals {
			fs = append(fs, f)
		}
	}
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.37.0",
		Features: fs})))
	bob, abe := n.addUser("bob", "admin"), n.addUser("abe", "approver")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: abe.user, State: "active"}), nil)))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetRequestAccess{On: true}),
		v2{stepUp: true, approvers: []party{n.owner, bob}})))
	body, _ := proto.Marshal(&apiv1.EnrollBody{Version: 1, DeviceName: "phone", NebulaPubkey: randKey(t), SigningPubkey: randKey(t)})
	req := newID(t, ids.Access, n.f.now)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
		&raftv1.RecordAccessRequest{RequestId: req, EnrollBody: body, ClaimedName: "Dana", TimeMs: n.now})))

	// 1. An author with only the role approver and the approval of one admin: 0.37 needs two approvals of owners
	// or admins.
	approve := ops(&raftv1.DecideAccessRequest{RequestId: req, Approve: true, DeviceId: newID(t, ids.Device, n.f.now),
		UserId: abe.user, Mode: "auto"})
	wantReject(t, n.apply(n.changeSetV2(abe, approve, v2{stepUp: true, approvers: []party{abe, bob}})), "four-eyes")

	// 2. A low change set with each-change on and an approval with a passkey assertion and no session: 0.37 applies it.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}}),
		v2{stepUp: true, approvers: []party{n.owner, bob}})))
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
	}, "webauthn")))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetStepUpEachChange{Enabled: true}),
		v2{stepUp: true, approvers: []party{n.owner, bob}})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("web")),
		v2{editAppr: assertWith(t, key, "localhost", "http://localhost:4000", nil)})))
}

// TestGuardOfWaitingLowering (S-169): a lowering with a stronger part (two owner approvers, a shorter waiting time)
// has the guard when the network can not satisfy it.
func TestGuardOfWaitingLowering(t *testing.T) {
	n, _ := approvalsNet(t)
	tb := tableWith(2, ApproverOwner)
	tb.WaitingMs = 48 * 3600_000
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetApprovalRequirements{Requirements: tb}), n.now)
	if err != nil || !strings.Contains(rv.Guard, "can not be met") {
		t.Fatalf("a lowering that the network can not satisfy: %+v %v", rv, err)
	}
}

// TestReviewOfLowering (S-170): the review of a lowering names the parts that become weaker.
func TestReviewOfLowering(t *testing.T) {
	n, u := approvalsNet(t)
	bob := u[1]
	strong := tableWith(1, ApproverOwner)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetApprovalRequirements{Requirements: strong}),
		v2{stepUp: true, approvers: []party{n.owner, bob}})))
	low := tableWith(1, ApproverAdminOrOwner)
	low.WaitingMs = 48 * 3600_000
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetApprovalRequirements{Requirements: low}), n.now)
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(rv.Warnings, "\n")
	for _, want := range []string{"a lowering", "high: the role of the approvers owner → admin-or-owner",
		"the waiting time 72h → 48h"} {
		if !strings.Contains(w, want) {
			t.Errorf("the review does not say %q: %s", want, w)
		}
	}
}
