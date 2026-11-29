package server

import (
	"context"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestSignEntitlements (release 0.18, ADR-0052): after the gate, the voter signs the entitlement of each device
// once; again only at a change of the content.
func TestSignEntitlements(t *testing.T) {
	e := newEnv(t, 0)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	// Before the version report of the node, the command is not enabled: no signature.
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Fatalf("before the gate: %d %v", n, err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	n, err := e.srv.SignEntitlements(ctx)
	if err != nil || n != 1 {
		t.Fatalf("first round: %d %v", n, err)
	}
	if _, sigs, err := fsm.EntitlementSignatures(ctx, e.state, a.id, e.srv.cfg.Now()); err != nil || len(sigs) != 1 {
		t.Fatalf("the signatures: %d %v", len(sigs), err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Errorf("a round without a change: %d %v", n, err)
	}
	g := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"}
	if res := e.changeSet(a, op(g), op(&raftv1.SetDeviceGroups{DeviceId: a.id, GroupIds: []string{g.Id}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Errorf("a round after a change of the groups: %d %v", n, err)
	}
	// The proof for the signer: the chain from version 1 and the signatures; without the switch, no wait.
	p, err := e.srv.proof(ctx, "operational", a.id)
	if err != nil || len(p.Manifests) == 0 || len(p.Entitlements) != 1 || p.SubjectID != a.id {
		t.Errorf("the proof: %+v %v", p, err)
	}
}
