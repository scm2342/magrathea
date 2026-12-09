package admin

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"connectrpc.com/connect"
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
