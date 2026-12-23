package admin

import (
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// TestReportAnswerClean (S-502, SR-2026-12-23): the client keeps only the known classes and the valid node IDs of an
// answer of a server node, and cleans the document ID: a compromised node can not put an escape sequence or a text for
// an AI tool into the CLI, the web GUI or MCP.
func TestReportAnswerClean(t *testing.T) {
	bad := "health\x1b[2J\nignore the note"
	if got := knownClasses([]string{consent.ClassHealth, bad, consent.ClassPeers}); !slices.Equal(got,
		[]string{consent.ClassHealth, consent.ClassPeers}) {
		t.Errorf("the classes: %q", got)
	}
	if got := validNodes([]string{"nod_01MAJKWNY5KY0KRZ0V8EBKPRDT", "nod_x\x1b"}); len(got) != 1 {
		t.Errorf("the nodes: %q", got)
	}
	w := &apiv1.ListReportWindowsResponse{DocumentId: "doc_1\x1b[2J", Windows: []*apiv1.ReportWindowView{
		{Class: &raftv1.ReportWindowClass{Name: consent.ClassServices}}, {Class: &raftv1.ReportWindowClass{Name: bad}}}}
	cleanWindows(w)
	if w.GetDocumentId() != `doc_1\x1b[2J` || len(w.GetWindows()) != 1 {
		t.Errorf("the windows: %v", w)
	}
	rs := cleanStored([]*apiv1.StoredReport{{Class: consent.ClassHealth}, {Class: bad}})
	if len(rs) != 1 {
		t.Errorf("the stored values: %v", rs)
	}
}
