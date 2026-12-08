package fsm

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// propose returns a ProposeChangeSet of author (the same signatures as changeSetV2).
func (n *adminNet) propose(author party, list []*raftv1.Operation, o v2) ([]byte, string) {
	t := n.t
	t.Helper()
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(n.changeSetV2(author, list, o), env); err != nil {
		t.Fatal(err)
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(env.GetPayload(), p); err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: p.GetChangeSet(), Approvals: p.GetApprovals(), TimeMs: p.GetTimeMs()})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: author.user})
	return data, cs(p.GetChangeSet()).GetId()
}

// decide returns an ApproveChangeSet of p for the proposed change set id at time timeMs.
func (n *adminNet) decide(p party, id string, d raftv1.Approval_Decision, stepUp bool, timeMs int64) []byte {
	n.t.Helper()
	if !stepUp {
		return n.decideWith(p, id, d, nil, timeMs)
	}
	return n.decideWith(p, id, d, func(*signv1.Session) {}, timeMs)
}

// decideWith is decide with a session (nil: none) that edit changes.
func (n *adminNet) decideWith(p party, id string, d raftv1.Approval_Decision, edit func(*signv1.Session), timeMs int64) []byte {
	t := n.t
	t.Helper()
	var raw, effects []byte
	var base uint64
	if err := n.db.QueryRow(`SELECT signed, effects_hash, base_revision FROM change_sets WHERE id = ?`, id).Scan(&raw, &effects, &base); err != nil {
		t.Fatal(err)
	}
	signedCS := &signv1.Signed{}
	if err := proto.Unmarshal(raw, signedCS); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(signedCS.GetBody())
	ap := &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: base, EffectsHash: effects, Decision: d,
		UserId: p.user, TimeMs: timeMs}
	if edit != nil {
		ap.Session = n.session(func(s *signv1.Session) { s.UserId, s.DeviceId = p.user, p.device; edit(s) }, nil)
	}
	signed, err := sign.SignMessage(sign.PurposeApproval, ap, p.key)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ApproveChangeSet{Approval: signed, TimeMs: timeMs})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPROVE_CHANGE_SET,
		Payload: payload, Signer: p.user})
	return data
}

func (n *adminNet) state(id string) string {
	var s string
	_ = n.db.QueryRow(`SELECT state FROM change_sets WHERE id = ?`, id).Scan(&s)
	return s
}

// TestProposals: change sets that wait for a second admin (plans/19).
func TestProposals(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	approve, rejectD := raftv1.Approval_DECISION_APPROVE, raftv1.Approval_DECISION_REJECT
	userState := func(id string) string {
		var s string
		_ = n.db.QueryRow(`SELECT state FROM users WHERE id = ?`, id).Scan(&s)
		return s
	}

	// A low change applies at once.
	data, id := n.propose(n.owner, ops(n.group("ops")), v2{})
	mustApply(t, n.apply(data))
	if n.state(id) != "applied" {
		t.Fatalf("low proposal: %s", n.state(id))
	}

	// High (disable carol): waits for the second admin.
	rev := n.revision()
	data, id = n.propose(n.owner, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" || n.revision() != rev || userState(carol.user) != "active" {
		t.Fatalf("proposal: %s, revision %d, carol %s", n.state(id), n.revision(), userState(carol.user))
	}
	// Carol (no admin role) can not decide on the change set of another user (F17).
	wantReject(t, n.apply(n.decide(carol, id, approve, true, n.now)), "the role owner or admin")
	wantReject(t, n.apply(n.decide(bob, id, approve, false, n.now)), "needs a step-up")
	mustApply(t, n.apply(n.decide(bob, id, approve, true, n.now)))
	if n.state(id) != "applied" || n.revision() != rev+1 || userState(carol.user) != "disabled" {
		t.Fatalf("after bob: %s, revision %d, carol %s", n.state(id), n.revision(), userState(carol.user))
	}

	// A rejection ends a proposal.
	data, id = n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(bob, id, rejectD, true, n.now))) // a rejection of risk medium or higher: a step-up
	if n.state(id) != "rejected" {
		t.Errorf("rejected: %s", n.state(id))
	}
	wantReject(t, n.apply(n.decide(n.owner, id, approve, true, n.now)), "not proposed")

	// A conflict: another change set applied in between.
	data, id = n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	data2, _ := n.propose(n.owner, ops(n.group("dev")), v2{})
	mustApply(t, n.apply(data2))
	wantReject(t, n.apply(n.decide(bob, id, approve, true, n.now)), "base revision")

	// An expired proposal.
	data, id = n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}),
		v2{stepUp: true, editCS: func(c *raftv1.ChangeSet) { c.ExpiresMs = n.now + 1000 }})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(bob, id, approve, true, n.now+2000)), "expired")
}

// decideRoot returns an ApproveChangeSet of p with a break-glass approval signed by root (ADR-0035).
func (n *adminNet) decideRoot(p party, id string, root sign.Signer, edit func(*raftv1.Approval)) []byte {
	t := n.t
	t.Helper()
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(n.decide(p, id, raftv1.Approval_DECISION_APPROVE, true, n.now), env); err != nil {
		t.Fatal(err)
	}
	pl := &raftv1.ApproveChangeSet{}
	if err := proto.Unmarshal(env.GetPayload(), pl); err != nil {
		t.Fatal(err)
	}
	body := &raftv1.Approval{}
	if err := proto.Unmarshal(pl.GetApproval().GetBody(), body); err != nil {
		t.Fatal(err)
	}
	rb := proto.Clone(body).(*raftv1.Approval)
	rb.UserId, rb.Session = "", nil
	if edit != nil {
		edit(rb)
	}
	signed, err := sign.SignMessage(sign.PurposeBreakGlass, rb, root)
	if err != nil {
		t.Fatal(err)
	}
	pl.RootApproval = signed
	env.Payload, _ = proto.Marshal(pl)
	out, _ := proto.Marshal(env)
	return out
}

// TestBreakGlass: an owner approves a high change set alone with the offline root (ADR-0035).
func TestBreakGlass(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	root := n.f.root
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	data, id := n.propose(n.owner, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" {
		t.Fatalf("proposal: %s", n.state(id))
	}
	stranger, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.decideRoot(n.owner, id, stranger, nil)), "signature of the offline root")
	wantReject(t, n.apply(n.decideRoot(n.owner, id, root, func(a *raftv1.Approval) { a.UserId = bob.user })), "has a user")
	wantReject(t, n.apply(n.decideRoot(n.owner, id, root, func(a *raftv1.Approval) { a.EffectsHash = make([]byte, 32) })),
		"another change set")
	wantReject(t, n.apply(n.decideRoot(bob, id, root, nil)), "only an active owner")
	rev := n.revision()
	mustApply(t, n.apply(n.decideRoot(n.owner, id, root, nil)))
	if n.state(id) != "applied" || n.revision() != rev+1 {
		t.Errorf("break-glass: %s, revision %d", n.state(id), n.revision())
	}

	// Without an offline root, there is no break-glass path.
	m := newAdminNet(t)
	b2 := m.addUser("bob", "admin")
	mustApply(t, m.apply(m.changeSet(m.owner, ops(&raftv1.SetUserState{UserId: m.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: b2.user, State: "active"}), nil)))
	data, id = m.propose(m.owner, ops(&raftv1.SetUserRoles{UserId: b2.user, Roles: []string{"viewer"}}), v2{stepUp: true})
	mustApply(t, m.apply(data))
	wantReject(t, m.apply(m.decideRoot(m.owner, id, stranger, nil)), "no offline root")
}

// proposeBare returns a ProposeChangeSet of the version without approvals (an MCP proposal, plans/22).
func (n *adminNet) proposeBare(author party, list []*raftv1.Operation, version uint32, origin string) ([]byte, string) {
	n.t.Helper()
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(n.changeSetV2(author, list, v2{editCS: func(c *raftv1.ChangeSet) { c.Origin = origin }}), env); err != nil {
		n.t.Fatal(err)
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(env.GetPayload(), p); err != nil {
		n.t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: p.GetChangeSet(), TimeMs: p.GetTimeMs()})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: version, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: author.user})
	return data, cs(p.GetChangeSet()).GetId()
}

// TestProposalWithoutApproval (plans/22, question 91): ProposeChangeSet version 2 records a change set without
// approvals; it applies only with the approval of its author, with the rules of its risk class.
func TestProposalWithoutApproval(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	approve := raftv1.Approval_DECISION_APPROVE

	// Version 1 needs the approval of the author.
	data, _ := n.proposeBare(n.owner, ops(n.group("v1")), 1, "")
	wantReject(t, n.apply(data), "the author did not approve")
	// The origin: short, without control characters.
	data, _ = n.proposeBare(n.owner, ops(n.group("long")), 2, "mcp: "+strings.Repeat("x", 200))
	wantReject(t, n.apply(data), "origin")
	data, _ = n.proposeBare(n.owner, ops(n.group("ctl")), 2, "mcp: evil\napproved by bob")
	wantReject(t, n.apply(data), "origin")

	// Low, version 2 without approvals: proposed, not applied.
	rev := n.revision()
	data, id := n.proposeBare(n.owner, ops(n.group("ai")), 2, "mcp: Claude Code")
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" || n.revision() != rev {
		t.Fatalf("bare proposal: %s, revision %d", n.state(id), n.revision())
	}
	// A proposal of an AI tool: each approval with a step-up for this change set (F31).
	var hash []byte
	if err := n.db.QueryRow(`SELECT hash FROM change_sets WHERE id = ?`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	forIt := func(s *signv1.Session) { s.StepUpChangeSet = hash }
	// Another admin can not apply it without the author.
	mustApply(t, n.apply(n.decideWith(bob, id, approve, forIt, n.now)))
	if n.state(id) != "proposed" || n.revision() != rev {
		t.Fatalf("after the approval of bob: %s, revision %d", n.state(id), n.revision())
	}
	// The author applies it.
	mustApply(t, n.apply(n.decideWith(n.owner, id, approve, forIt, n.now)))
	if n.state(id) != "applied" || n.revision() != rev+1 {
		t.Fatalf("after the approval of the author: %s", n.state(id))
	}

	// Medium (a new user): the approval of the author needs the step-up.
	data, id = n.proposeBare(n.owner, ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "dave", DisplayName: "Dave"}), 2, "mcp: test")
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(n.owner, id, approve, false, n.now)), "step-up")
	if err := n.db.QueryRow(`SELECT hash FROM change_sets WHERE id = ?`, id).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.decideWith(n.owner, id, approve, forIt, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("medium after the step-up: %s", n.state(id))
	}
}

// TestRejectConflict (the owner, 2026-12-08): a proposal in conflict (another change set applied after it) can be
// rejected, by its author (a withdrawal) or by another owner or admin; before, the check of the base revision refused
// each decision, and the proposal stayed until it expired. The author can also withdraw a proposal without a conflict
// (before: "already decided", the own approval of the proposal). An approval of a conflict stays refused. While a node lacks
// the gate, the rule of the older releases applies (the same result on each node).
func TestRejectConflict(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	n.enableAll()
	approve, rejectD := raftv1.Approval_DECISION_APPROVE, raftv1.Approval_DECISION_REJECT
	conflict := func() string {
		t.Helper()
		data, id := n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}),
			v2{stepUp: true})
		mustApply(t, n.apply(data))
		other, _ := n.propose(n.owner, ops(n.group(fmt.Sprintf("g%d", n.revision()))), v2{})
		mustApply(t, n.apply(other))
		return id
	}
	id := conflict()
	wantReject(t, n.apply(n.decide(bob, id, approve, true, n.now)), "base revision")
	wantReject(t, n.apply(n.decide(bob, id, rejectD, false, n.now)), "step-up") // risk medium: as before
	mustApply(t, n.apply(n.decide(bob, id, rejectD, true, n.now)))
	if n.state(id) != "rejected" {
		t.Errorf("the rejection by another admin: %s", n.state(id))
	}
	id = conflict()
	mustApply(t, n.apply(n.decide(n.owner, id, rejectD, false, n.now))) // the author withdraws it
	if n.state(id) != "rejected" {
		t.Errorf("the withdrawal: %s", n.state(id))
	}
	data, id := n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}),
		v2{stepUp: true})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(n.owner, id, approve, true, n.now)), "already decided")
	mustApply(t, n.apply(n.decide(n.owner, id, rejectD, false, n.now)))
	var decision string
	_ = n.db.QueryRow(`SELECT decision FROM change_set_approvals WHERE change_set_id = ? AND user_id = ?`, id,
		n.owner.user).Scan(&decision)
	if n.state(id) != "rejected" || decision != "reject" {
		t.Errorf("the withdrawal without a conflict: %s, the decision of the author %q", n.state(id), decision)
	}
}

// TestRejectConflictWithoutGate: while a node lacks check/reject-proposal, the rules of the older releases apply.
func TestRejectConflictWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	var old []string
	for _, f := range Features() {
		if f != featureRejectProposal {
			old = append(old, f)
		}
	}
	node := n.nodeID()
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.39.2",
		Features: old})))
	data, id := n.propose(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}}),
		v2{stepUp: true})
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(n.owner, id, raftv1.Approval_DECISION_REJECT, false, n.now)), "already decided")
	other, _ := n.propose(n.owner, ops(n.group("dev")), v2{})
	mustApply(t, n.apply(other))
	wantReject(t, n.apply(n.decide(bob, id, raftv1.Approval_DECISION_REJECT, true, n.now)), "base revision")
}
