package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// The tests of the findings of SR-2026-12-12 (plan 30).

// TestS261RiskBeforeOperations: the risk class of a change of a document comes from the state before the operation,
// through the entry point (Preview), not only from the helper. Before the fix the rules read the changed row: off by
// PutDocument and the retirement of a required user document were medium, a weaker attestation high.
func TestS261RiskBeforeOperations(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(86400_000)
	id := newID(t, ids.Document, n.f.now)
	put := func(req bool, period, grace int64) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Review", Target: "network",
			Required: req, AcceptValidMs: period, GraceMs: grace})
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(true, 30*day, day), nil)))
	rid := newID(t, ids.Document, n.f.now)
	role := func(req bool, grace int64) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: rid, Type: consent.TypeRole, Title: "Viewers", Text: "Read only.",
			Target: "role:viewer", Required: req, GraceMs: grace})
	}
	mustApply(t, n.apply(n.changeSet(n.owner, role(true, day), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	tid := newID(t, ids.Document, n.f.now)
	terms := func(req bool) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: tid, Type: "terms", Title: "T", Text: "x", Target: "network",
			Required: req, GraceMs: day})
	}
	mustApply(t, n.apply(n.changeSet(n.owner, terms(true), nil)))
	for _, c := range []struct {
		name string
		ops  []*raftv1.Operation
		want Risk
	}{
		{"review the same", put(true, 30*day, day), RiskHigh},
		{"review off by PutDocument", put(false, 30*day, day), RiskCritical},
		{"review another period", put(true, 31*day, day), RiskCritical},
		{"review a longer grace period", put(true, 30*day, 2*day), RiskCritical},
		{"review SetDocumentRequired, a longer grace period", ops(&raftv1.SetDocumentRequired{DocumentId: id,
			Required: true, GraceMs: 3 * day}), RiskCritical},
		{"role off by PutDocument", role(false, day), RiskCritical},
		{"role a longer grace period", role(true, 5*day), RiskCritical},
		{"terms retired", ops(&raftv1.RetireDocument{DocumentId: tid}), RiskHigh},
		{"terms off by PutDocument", terms(false), RiskHigh},
	} {
		rv, err := Preview(ctx, n.db, n.owner.user, c.ops, n.now)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if rv.Risk != c.want {
			t.Errorf("%s: risk %v, want %v", c.name, rv.Risk, c.want)
		}
	}
}

// TestS261OneAdminCanNotTurnOff: one owner and two admins; the admin bob turns a required role attestation off with
// a PutDocument without required. The change set is critical and waits for a second approver (before the fix: medium,
// applied by bob alone).
func TestS261OneAdminCanNotTurnOff(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob, carol := n.addUser("bob", "admin"), n.addUser("carol", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	day := int64(86400_000)
	rid := newID(t, ids.Document, n.f.now)
	role := func(req bool) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: rid, Type: consent.TypeRole, Title: "Admins", Text: "Duties.",
			Target: "role:admin", Required: req, GraceMs: day})
	}
	if st := n.approveAll(role(true), bob); st != "applied" {
		t.Fatalf("setup: %s", st)
	}
	data, id := n.propose(bob, role(false), v2{stepUp: true})
	n.apply(data)
	if st := n.state(id); st != "proposed" {
		t.Fatalf("off by PutDocument, bob alone: state %s, want proposed", st)
	}
	var req bool
	if err := n.db.QueryRow(`SELECT required FROM documents WHERE id = ?`, rid).Scan(&req); err != nil || !req {
		t.Fatalf("required %v (%v), want true", req, err)
	}
}
