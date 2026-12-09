package admin

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestExportDocumentAPI (plan 43 step a): ConfigService.Export through the agent socket gives the canonical document
// of the current revision with its hash; a user without a read role gets no document.
func TestExportDocumentAPI(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	gid, _ := alice.NewID(ids.Group)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "web", Description: "the web servers"})); err != nil {
		t.Fatal(err)
	}
	r, err := alice.ExportDocument(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := netdoc.Parse(r.GetDocument())
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, r.GetDocument())
	}
	if d.Groups["web"].Description != "the web servers" || r.GetRevision() == 0 || d.Options == nil {
		t.Errorf("the export: revision %d\n%s", r.GetRevision(), r.GetDocument())
	}
	if h := sha256.Sum256(r.GetDocument()); string(h[:]) != string(r.GetDocumentHash()) {
		t.Error("the document hash is not the SHA-256 of the document")
	}
	part, err := alice.ExportDocument(ctx, []string{"groups"})
	if err != nil || strings.Contains(string(part.GetDocument()), "options:") {
		t.Errorf("only groups: %v\n%s", err, part.GetDocument())
	}
	if _, err := alice.ExportDocument(ctx, []string{"firewall"}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("an unknown type: %v", err)
	}
	pat, _ := invite(t, alice, "pat")
	if _, err := pat.ExportDocument(ctx, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a user without a role: %v", err)
	}
}

// TestPlanDocumentAPI (plan 43 step b): ConfigService.Plan of the export has no operation; a changed document gives
// the lines, the operations and the review; it changes nothing. A broken document, a document of another network and
// a user without a read role are refused.
func TestPlanDocumentAPI(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	exp, err := alice.ExportDocument(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := alice.PlanDocument(ctx, exp.GetDocument())
	if err != nil || len(p.GetOperations()) != 0 || p.GetBaseRevision() != exp.GetRevision() {
		t.Fatalf("the plan of the export: %v %v", p.GetLines(), err)
	}
	doc := strings.Replace(string(exp.GetDocument()), "groups:", "groups:\n  db:\n    description: the databases", 1)
	if !strings.Contains(doc, "db:") {
		doc += "groups:\n  db:\n    description: the databases\n"
	}
	p, err = alice.PlanDocument(ctx, []byte("# a comment\n"+doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.GetLines()) != 1 || p.GetLines()[0] != "+ group db" || p.GetEffects().GetRiskClass() == 0 ||
		len(p.GetOperations()) != 1 || p.GetOperations()[0].GetCreateGroup().GetId() == "" {
		t.Errorf("the plan: %v, risk %v", p.GetLines(), p.GetEffects().GetRiskClass())
	}
	if h := sha256.Sum256(p.GetDocument()); string(h[:]) != string(p.GetDocumentHash()) || strings.Contains(string(p.GetDocument()), "#") {
		t.Error("the canonical form and its hash")
	}
	if again, _ := alice.ExportDocument(ctx, []string{"groups"}); strings.Contains(string(again.GetDocument()), "db:") {
		t.Error("the plan changed the network")
	}
	if _, err := alice.PlanDocument(ctx, []byte("version: 1\nnetwork: x\nfirewall: y\n")); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a broken document: %v", err)
	}
	other := strings.Replace(string(exp.GetDocument()), "network: ", "network: other-", 1)
	if _, err := alice.PlanDocument(ctx, []byte(other)); connect.CodeOf(err) != connect.CodeInvalidArgument ||
		!strings.Contains(err.Error(), "network") {
		t.Errorf("another network: %v", err)
	}
	pat, _ := invite(t, alice, "pat")
	if _, err := pat.PlanDocument(ctx, exp.GetDocument()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a user without a role: %v", err)
	}
}

// TestConfigExportPlanPropose (plan 43 §11, step c): a user exports, edits, plans and proposes; the same document on
// the same revision is the same change set (idempotent); the author approves it with the step-up for this change set,
// and the network is the document.
func TestConfigExportPlanPropose(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	exp, err := alice.ExportDocument(ctx, []string{"groups"})
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(exp.GetDocument()), "groups:", "groups:\n  db:\n    description: the databases", 1)
	if !strings.Contains(doc, "db:") {
		doc += "groups:\n  db:\n    description: the databases\n"
	}
	plan, err := alice.PlanDocument(ctx, []byte(doc))
	if err != nil || len(plan.GetOperations()) != 1 {
		t.Fatalf("the plan: %v %v", plan.GetLines(), err)
	}
	r, err := alice.ProposeDocument(ctx, plan, "config: abc123", false)
	if err != nil {
		t.Fatal(err)
	}
	if r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED || r.GetExisting() {
		t.Fatalf("the proposal: %v", r)
	}
	again, err := alice.ProposeDocument(ctx, plan, "config: abc123", false)
	if err != nil || !again.GetExisting() || again.GetChangeSetId() != r.GetChangeSetId() {
		t.Errorf("the same document again: %v %v", again, err)
	}
	if resp, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil ||
		resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("the approval: %v %v", resp, err)
	}
	after, err := alice.ExportDocument(ctx, []string{"groups"})
	if err != nil || !strings.Contains(string(after.GetDocument()), "db:\n    description: the databases") {
		t.Errorf("the network after the approval: %v\n%s", err, after.GetDocument())
	}
	g, err := alice.ChangeSet(ctx, r.GetChangeSetId())
	if err != nil || Decode(g).CS.GetOrigin() != "config: abc123" || len(Decode(g).CS.GetDocumentHash()) != 32 {
		t.Errorf("the change set: %v", err)
	}
	if p, _ := alice.PlanDocument(ctx, []byte(doc)); len(p.GetOperations()) != 0 {
		t.Errorf("a plan after the apply: %v", p.GetLines())
	}
}

// TestConfigSecrets (plan 43 §3.4, TestExportNoSecrets of §11): a new client secret comes with -secret (the client
// seals it); the export has only the reference; a later plan with the reference keeps it; a reference to a secret that
// the network does not have is an error of the plan.
func TestConfigSecrets(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	doc := "version: 1\nnetwork: " + networkName(t, alice) + "\nidps:\n  corp:\n    issuer: https://idp.example.com\n" +
		"    clients:\n      web:\n        id: magrathea-web\n        auth: secret\n        secret:\n          ref: idp/corp/web\n"
	if _, err := alice.PlanDocument(ctx, []byte(doc)); err == nil || !strings.Contains(err.Error(), "-secret idp/corp/web") {
		t.Fatalf("a reference without a secret: %v", err)
	}
	plan, err := alice.PlanDocument(ctx, []byte(doc), "idp/corp/web")
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.SealIdpSecrets(ctx, plan, map[string]string{"idp/corp/web": "s3cret-value"}); err != nil {
		t.Fatal(err)
	}
	r, err := alice.ProposeDocument(ctx, plan, "config: secrets", false)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil ||
		resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("the approval: %v %v", resp, err)
	}
	exp, err := alice.ExportDocument(ctx, []string{"idps"})
	if err != nil || !strings.Contains(string(exp.GetDocument()), "ref: idp/corp/web") ||
		strings.Contains(string(exp.GetDocument()), "s3cret") {
		t.Errorf("the export: %v\n%s", err, exp.GetDocument())
	}
	if p, err := alice.PlanDocument(ctx, exp.GetDocument()); err != nil || len(p.GetOperations()) != 0 {
		t.Errorf("the plan of the export keeps the secret: %v %v", p.GetLines(), err)
	}
}

// networkName is the name of the network of the client (from its export).
func networkName(t *testing.T, c *Client) string {
	t.Helper()
	r, err := c.ExportDocument(context.Background(), []string{"policy"})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(r.GetDocument()), "\n") {
		if n, ok := strings.CutPrefix(l, "network: "); ok {
			return n
		}
	}
	t.Fatal("no network name")
	return ""
}

// TestDeletionRiskAPI (plan 43 §5.1): a document that deletes all DNS records is high in the plan, in the review of
// the proposal and in the state machine (the approval signs the same effects).
func TestDeletionRiskAPI(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	id, _ := alice.NewID(ids.DNSRecord)
	if _, err := alice.Submit(ctx, Op(&raftv1.PutDNSRecord{Id: id, Name: "gitlab", Type: "A", Value: "10.87.0.30",
		TtlS: 300})); err != nil {
		t.Fatal(err)
	}
	doc := "version: 1\nnetwork: " + networkName(t, alice) + "\ndns:\n  records: []\n"
	plan, err := alice.PlanDocument(ctx, []byte(doc))
	if err != nil || plan.GetEffects().GetRiskClass() != apiv1.RiskClass_RISK_CLASS_HIGH || plan.GetDeletions() != 1 {
		t.Fatalf("the plan: %v %v %v", plan.GetEffects().GetRiskClass(), plan.GetDeletions(), err)
	}
	r, err := alice.ProposeDocument(ctx, plan, "config: delete", false)
	if err != nil {
		t.Fatal(err)
	}
	g, err := alice.ChangeSet(ctx, r.GetChangeSetId())
	if err != nil || g.GetEffects().GetRiskClass() != apiv1.RiskClass_RISK_CLASS_HIGH {
		t.Errorf("the review of the proposal: %v %v", g.GetEffects().GetRiskClass(), err)
	}
	if resp, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil ||
		resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("the approval: %v %v", resp, err)
	}
}

// TestConfigDriftAPI (plan 43 §5.2): after a document, config status has the type without drift; a change in a
// frontend is drift, also in the plan of the document.
func TestConfigDriftAPI(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	doc := "version: 1\nnetwork: " + networkName(t, alice) + "\ngroups:\n  db: {}\n"
	plan, err := alice.PlanDocument(ctx, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	r, err := alice.ProposeDocument(ctx, plan, "config: drift", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approveHuman(t, alice, "alice", r.GetChangeSetId()); err != nil {
		t.Fatal(err)
	}
	st, err := alice.ConfigStatus(ctx)
	if err != nil || len(st.GetTypes()) != 1 || st.GetTypes()[0].GetType() != "groups" || st.GetTypes()[0].GetDrifted() {
		t.Fatalf("after the document: %v %v", st.GetTypes(), err)
	}
	gid, _ := alice.NewID(ids.Group)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "ops"})); err != nil {
		t.Fatal(err)
	}
	st, err = alice.ConfigStatus(ctx)
	if err != nil || !st.GetTypes()[0].GetDrifted() || strings.Join(st.GetTypes()[0].GetLines(), ";") != "+ group ops" ||
		len(st.GetTypes()[0].GetRevisions()) != 1 || st.GetTypes()[0].GetRevisions()[0].GetAuthor() != "alice" {
		t.Errorf("after a change in a frontend: %v %v", st.GetTypes(), err)
	}
	p, err := alice.PlanDocument(ctx, []byte(doc))
	if err != nil || len(p.GetDrift()) != 1 || !p.GetDrift()[0].GetDrifted() || len(p.GetLines()) != 1 {
		t.Errorf("the plan shows the drift: %v %v %v", p.GetDrift(), p.GetLines(), err)
	}
}
