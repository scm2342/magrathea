package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestRejectDocumentStepUp (S-206, SR-2026-12-09): the rejection of the document proposal of another user that
// deletes an object needs a step-up: each operation that the deletion rule counts is medium by itself.
func TestRejectDocumentStepUp(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, n.dnsRecord("a", "A", "10.87.0.30"),
		n.dnsRecord("b", "A", "10.87.0.31")), nil)))
	n.enableAll()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := &netdoc.Document{Version: 1, Network: cur.Network, DNS: &netdoc.DNS{Records: cur.DNS.Records[:1]}}
	raw, _ := netdoc.Write(doc)
	r, err := NewDocResolver(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := netdoc.Diff(&netdoc.Document{Version: 1, Network: cur.Network, DNS: cur.DNS}, doc, r)
	if err != nil {
		t.Fatal(err)
	}
	data, id := n.docProposal(n.owner, p.Operations, raw, false, 3, nil)
	mustApply(t, n.apply(data))
	res := n.apply(n.decide(bob, id, raftv1.Approval_DECISION_REJECT, false, n.now))
	wantReject(t, res, "step-up")
}
