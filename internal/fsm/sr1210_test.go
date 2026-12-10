package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// The tests of the findings of SR-2026-12-10 (plan 30).

// TestS244ReviewWeaker: a change of a required access review that starts its periods again (another period) or makes
// its grace period longer is critical and only for owners, as the review off (else two admins hold off the lapse of
// their own roles). The same period and grace stay high, without the owner rule.
func TestS244ReviewWeaker(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(86400_000)
	id := newID(t, ids.Document, n.f.now)
	put := func(period, grace int64) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Review", Target: "network",
			Required: true, AcceptValidMs: period, GraceMs: grace})
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(30*day, day), nil)))
	for _, c := range []struct {
		name  string
		ops   []*raftv1.Operation
		owner bool
	}{
		{"the same period and grace", put(30*day, day), false},
		{"a shorter grace period", put(30*day, day/2), false},
		{"another period", put(31*day, day), true},
		{"a longer grace period", put(30*day, 2*day), true},
		{"SetDocumentRequired with a longer grace period", ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true,
			GraceMs: 3 * day}), true},
	} {
		tx := mustTx(t, n.db)
		r := (&changeSet{net: &network{}, apply: &apply{tx: tx}}).operationsRisk(c.ops)
		on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), c.ops[0])
		_ = tx.Rollback()
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]Risk{false: RiskHigh, true: RiskCritical}[c.owner]; r != want || on != c.owner {
			t.Errorf("%s: risk %v (want %v), only owners %v", c.name, r, want, on)
		}
	}
}
