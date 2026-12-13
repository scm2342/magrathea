package fsm

import (
	"crypto/sha256"
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/passkeytest"
	"google.golang.org/protobuf/proto"
)

// TestS302ProposalLimitAcrossRevisions (SR-2026-12-13c, A-01): the limit of S-280 counted only the proposals on the
// current revision; a member made a new revision alone (a rename of the own device) and got 10 more each time. The
// rows of the older revisions stayed for all time. Now a new proposal first deletes the dead proposals of the user
// (an older revision: nobody can approve them), and the limit counts all open ones.
func TestS302ProposalLimitAcrossRevisions(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	m := n.addUser("mallory")
	rename := func(s string) []*raftv1.Operation {
		return ops(&raftv1.RenameDevice{DeviceId: m.device, Name: s})
	}
	for round := range 5 {
		for i := range maxUserProposals {
			mustApply(t, n.apply(n.proposeEdit(m, rename(fmt.Sprintf("m%d-%d", round, i)), func(c *raftv1.ChangeSet) { c.Origin = "mcp: x" })))
		}
		wantReject(t, n.apply(n.proposeEdit(m, rename("x99"), nil)), "open proposals")
		mustApply(t, n.apply(n.changeSetV2(m, rename(fmt.Sprintf("bump%d", round)), v2{})))
	}
	var rows int
	if err := n.db.QueryRow(`SELECT count(*) FROM change_sets WHERE author_user_id = ? AND state = 'proposed'`, m.user).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows > maxUserProposals {
		t.Errorf("mallory has %d rows in the state proposed, the limit is %d", rows, maxUserProposals)
	}
}

// TestS303ProposerAuthorStepUp (SR-2026-12-13c, A-02): the table needs a passkey of the author at medium to critical;
// a change set of a proposer applied with the approval of one owner without a passkey (only the step-up of the
// approvers). Now each approval of a proposer change set needs the stronger level.
func TestS303ProposerAuthorStepUp(t *testing.T) {
	n := documentState(t)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"}),
		v2{stepUp: true})))
	ci := n.newProposer("ci", netdoc.TypeGroups, netdoc.TypeMemberships, netdoc.TypePolicy)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	change := func(o any) []byte { return n.changeSetV2(n.owner, ops(o), v2{stepUp: true}) }
	mustApply(t, n.apply(change(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}})))
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
	}, "webauthn")))
	tb := FloorTable()
	tb.Medium.StepUp, tb.High.StepUp, tb.Critical.StepUp = StepUpPasskey, StepUpPasskey, StepUpPasskey
	mustApply(t, n.apply(change(&raftv1.SetApprovalRequirements{Requirements: tb})))

	// Control: the owner as the author, with a step-up but without a passkey: refused.
	g := n.group("ctl")
	res := n.apply(n.changeSetV2(n.owner, ops(g, &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{n.owner.user}}), v2{stepUp: true}))
	t.Logf("the owner as the author without a passkey: rejected=%v reason=%q", res.Rejected(), res.Reason)

	doc, list := docPlan(t, n, nil)
	rv, err := Preview(ctx, n.db, n.owner.user, list, n.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the risk of the plan: %v", rv.Risk)
	data, id := n.proposerDoc(ci, ci.key, list, doc)
	mustApply(t, n.apply(data))
	// The approval of the owner with a step-up for this change set, but without a passkey assertion: refused.
	var signed []byte
	_ = n.db.QueryRow(`SELECT signed FROM change_sets WHERE id = ?`, id).Scan(&signed)
	sc := &signv1.Signed{}
	_ = proto.Unmarshal(signed, sc)
	hash := sha256.Sum256(sc.GetBody())
	wantReject(t, n.apply(n.decideWith(n.owner, id, raftv1.Approval_DECISION_APPROVE,
		func(s *signv1.Session) { s.StepUpChangeSet = hash[:] }, n.now)), "a passkey in the approval")
	if got := n.state(id); got != "proposed" {
		t.Errorf("a change set of risk %v is %s without the passkey that the table requires of the author", rv.Risk, got)
	}
}
