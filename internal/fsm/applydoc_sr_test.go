package fsm

import (
	"crypto/sha256"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestApplyWithDocumentHash (S-197, SR-2026-12-09): APPLY_CHANGE_SET of a change set with a document hash, without
// the document, is refused: else no check of plan 43 §8.3, no deletion rule and no record of the document.
func TestApplyWithDocumentHash(t *testing.T) {
	n := documentState(t)
	doc, list := docPlan(t, n, nil)
	var short []*raftv1.Operation
	for _, op := range list {
		if op.GetSetGroupMembers() == nil {
			short = append(short, op)
		}
	}
	h := sha256.Sum256(doc)
	data := n.changeSetV2(n.owner, short, v2{stepUp: true, effects: make([]byte, 32), editCS: func(c *raftv1.ChangeSet) {
		c.DocumentHash = h[:]
		c.DocumentTypes = []string{netdoc.TypePolicy, netdoc.TypeGroups, netdoc.TypeMemberships}
	}})
	wantReject(t, n.apply(data), "without its document")
}
