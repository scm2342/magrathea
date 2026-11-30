package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestEdgeAttachment (release 0.22, plan 32 §4.4): the URLs, the pin, the undo, the risk high.
func TestEdgeAttachment(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)}) }
	for _, c := range []struct {
		op   *raftv1.SetEdgeAttachment
		want string
	}{
		{&raftv1.SetEdgeAttachment{PublicUrl: "http://join.acme.org/n/prod"}, "public URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/prod"}, "public URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/n/prod", RelayUrl: "https://relay/x"}, "relay URL"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/n/prod", Spki: []byte{1}}, "32 bytes"},
		{&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/n/prod", Remove: true}, "does not exist"},
	} {
		wantReject(t, n.apply(refused(c.op)), c.want)
	}
	op := &raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/apps/n/prod", RelayUrl: "https://10.0.0.5:8443"}
	if r := (&changeSet{}).operationsRisk(ops(op)); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(change(op)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetSetEdgeAttachment().GetRemove() {
		t.Errorf("the undo: %v", u)
	}
	mustApply(t, n.apply(change(&raftv1.SetEdgeAttachment{PublicUrl: op.PublicUrl, Remove: true})))
	if c := count(t, n.db, "edge_attachments"); c != 0 {
		t.Errorf("%d attachments", c)
	}
}
