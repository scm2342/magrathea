package admin

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// TestProposerAPI (plan 43 §6, §11 TestProposerAuth): a proposer exports and plans only its object types, proposes a
// document that waits for a human, reads the state of its proposal, withdraws one, and can not call another
// procedure; an owner approves with the step-up; after the revocation the proposer is refused.
func TestProposerAPI(t *testing.T) {
	n := ownerNode(t, nil)
	alice := n.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	bob, _ := invite(t, alice, "bob") // a member without a role (S-304)
	seed, pub, err := NewProposerSeed()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := ids.New(ids.Proposer, time.Now())
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateProposer{Id: id, Name: "ci", PublicKey: pub, Types: []string{"groups"},
		ExpiresMs: time.Now().Add(24 * time.Hour).UnixMilli()})); err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Parse(n.joinText)
	if err != nil {
		t.Fatal(err)
	}
	d := &signv1.Descriptor{}
	if err := proto.Unmarshal(sd.GetBody().GetBody(), d); err != nil {
		t.Fatal(err)
	}
	fp, _ := hex.DecodeString(n.fingerprint)
	tok := &apiv1.ProposerToken{Version: 1, NetworkId: alice.NetworkID(), NetworkFingerprint: fp, ProposerId: id, Seed: seed,
		Targets: []*apiv1.ProposerTarget{{NodeId: d.GetIssuerNodeId(), Base: d.GetEndpoints()[0], Pins: d.GetPins()}}}
	text, err := EncodeProposerToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseProposerToken(text)
	if err != nil {
		t.Fatal(err)
	}
	ci, err := NewProposerClient(ctx, parsed)
	if err != nil {
		t.Fatal(err)
	}

	// Export and plan of its types only.
	exp, err := ci.ExportDocument(ctx, []string{"groups"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ci.ExportDocument(ctx, []string{"dns"}); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("an export of another type: %v", err)
	}
	if _, err := ci.ExportDocument(ctx, nil); err != nil { // all its types
		t.Errorf("an export of all its types: %v", err)
	}
	doc := strings.Replace(string(exp.GetDocument()), "groups:", "groups:\n  db:\n    description: the databases", 1)
	if !strings.Contains(doc, "db:") {
		doc += "groups:\n  db:\n    description: the databases\n"
	}
	plan, err := ci.PlanDocument(ctx, []byte(doc))
	if err != nil || len(plan.GetOperations()) != 1 || plan.GetEffects().GetRiskClass() == 0 {
		t.Fatalf("the plan of the proposer: %v %v", plan, err)
	}
	// S-230 (SR-2026-12-09b): no device names and no logins for a proposer.
	if e := plan.GetEffects(); len(e.GetChangedHosts())+len(e.GetNewCertificates())+len(e.GetReachabilityDiff())+
		len(e.GetWarnings()) > 0 {
		t.Errorf("the effects for a proposer: %v", e)
	}
	for _, ts := range plan.GetDrift() {
		for _, r := range ts.GetRevisions() {
			if r.GetAuthor() != "" {
				t.Errorf("a login in the drift for a proposer: %v", r)
			}
		}
	}
	r, err := ci.ProposeDocument(ctx, plan, "config: ci-1", false)
	if err != nil || r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		t.Fatalf("the proposal: %v %v", r, err)
	}
	if st, err := ci.ProposalState(ctx, r.GetChangeSetId()); err != nil || st.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		t.Errorf("the state of the proposal: %v %v", st, err)
	}

	// S-304 (SR-2026-12-13c): a member without a reading role does not read the change set of a proposer (its author
	// is NULL in the state; the check failed open).
	if g, err := bob.ChangeSet(ctx, r.GetChangeSetId()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a member reads the change set of the proposer: %v %v", g != nil, err)
	}

	// Only the five procedures.
	if _, err := ci.ConfigStatus(ctx); err == nil {
		t.Error("a proposer reads the status")
	}
	if _, err := ci.Users(ctx); err == nil {
		t.Error("a proposer reads the users")
	}

	// A human approves (the step-up for this change set).
	if resp, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil ||
		resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("the approval of the owner: %v %v", resp, err)
	}
	if g, err := alice.ChangeSet(ctx, r.GetChangeSetId()); err != nil || Decode(g).CS.GetProposerId() != id {
		t.Errorf("the change set of the proposer: %v", err)
	}

	// The withdrawal of an own proposal.
	doc2 := strings.Replace(doc, "the databases", "the database servers", 1)
	plan2, err := ci.PlanDocument(ctx, []byte(doc2))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := ci.ProposeDocument(ctx, plan2, "config: ci-2", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ci.WithdrawProposal(ctx, r2.GetChangeSetId()); err != nil {
		t.Fatal(err)
	}
	if st, _ := ci.ProposalState(ctx, r2.GetChangeSetId()); st.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED {
		t.Errorf("after the withdrawal: %v", st)
	}

	// S-205: a proposal with replace withdraws the older open proposal of the proposer, with an audit record.
	r3, err := ci.ProposeDocument(ctx, plan2, "config: ci-3", false)
	if err != nil {
		t.Fatal(err)
	}
	doc4 := strings.Replace(doc, "the databases", "the database hosts", 1)
	plan4, err := ci.PlanDocument(ctx, []byte(doc4))
	if err != nil {
		t.Fatal(err)
	}
	r4, err := ci.ProposeDocument(ctx, plan4, "config: ci-4", true)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := ci.ProposalState(ctx, r3.GetChangeSetId()); st.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED {
		t.Errorf("the replaced proposal: %v", st)
	}
	withdrawn := false
	for i := 0; i < 100 && !withdrawn; i++ {
		events, err := alice.AuditEvents(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			withdrawn = withdrawn || e.GetAction() == "change_set.rejected" && e.GetTarget() == r3.GetChangeSetId() &&
				strings.Contains(e.GetDetailsJson(), r4.GetChangeSetId())
		}
		if !withdrawn {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !withdrawn {
		t.Error("no audit record of the replaced proposal")
	}

	// The revocation: refused from then on.
	if _, err := alice.Submit(ctx, Op(&raftv1.RevokeProposer{ProposerId: id})); err != nil {
		t.Fatal(err)
	}
	if _, err := ci.ExportDocument(ctx, []string{"groups"}); err == nil {
		t.Error("a revoked proposer exports")
	}
	if ps, err := alice.Proposers(ctx); err != nil || len(ps) != 1 || ps[0].GetRevokedMs() == 0 || ps[0].GetCreatedBy() != "alice" {
		t.Errorf("the list of the proposers: %v %v", ps, err)
	}
}

// TestManagedScopesAPI (plan 43 §7): a managed object type refuses a direct change through the API with the reason;
// the status shows the managed types; a document of the type passes.
func TestManagedScopesAPI(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if _, err := alice.Submit(ctx, Op(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{{Type: "groups"}}})); err != nil {
		t.Fatal(err)
	}
	st, err := alice.ConfigStatus(ctx)
	if err != nil || len(st.GetManaged()) != 1 || st.GetManaged()[0].GetType() != "groups" {
		t.Fatalf("the status: %v %v", st, err)
	}
	gid, _ := alice.NewID(ids.Group)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "db"})); err == nil ||
		!strings.Contains(err.Error(), "managed by a file") || !strings.Contains(err.Error(), "does not apply") {
		t.Fatalf("a direct change of a managed type: %v", err)
	}
	exp, err := alice.ExportDocument(ctx, []string{"groups"})
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(exp.GetDocument()), "groups:", "groups:\n  db:\n    description: the databases", 1)
	if !strings.Contains(doc, "db:") {
		doc += "groups:\n  db:\n    description: the databases\n"
	}
	plan, err := alice.PlanDocument(ctx, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r, err := alice.ProposeDocument(ctx, plan, "config: m1", false)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil ||
		resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("a document of the managed type: %v %v", resp, err)
	}
}
