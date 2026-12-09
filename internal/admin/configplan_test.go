package admin

import (
	"crypto/sha256"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestCheckPlan (S-189, SR-2026-12-09): the client signs only a plan of its own document: the canonical form, the
// hash and the types of the file of the admin, not the ones that one node gives.
func TestCheckPlan(t *testing.T) {
	file := []byte("version: 1\nnetwork: home\ngroups:\n  staff: {}\n")
	d, err := netdoc.Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	canon, _ := netdoc.Write(d)
	h := sha256.Sum256(canon)
	good := &apiv1.PlanResponse{Document: canon, DocumentHash: h[:], Types: []string{netdoc.TypeGroups}}
	if err := checkPlan(file, good); err != nil {
		t.Fatalf("the plan of the file: %v", err)
	}
	other := []byte("version: 1\nnetwork: home\ngroups:\n  evil: {}\n")
	od, _ := netdoc.Parse(other)
	ocanon, _ := netdoc.Write(od)
	oh := sha256.Sum256(ocanon)
	for name, p := range map[string]*apiv1.PlanResponse{
		"another document": {Document: ocanon, DocumentHash: oh[:], Types: []string{netdoc.TypeGroups}},
		"another hash":     {Document: canon, DocumentHash: oh[:], Types: []string{netdoc.TypeGroups}},
		"other types":      {Document: canon, DocumentHash: h[:], Types: []string{netdoc.TypeGroups, netdoc.TypePolicy}},
	} {
		if err := checkPlan(file, p); err == nil || !strings.Contains(err.Error(), "not the plan of the document") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
