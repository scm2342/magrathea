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
