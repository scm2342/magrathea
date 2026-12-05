package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestStepUpEachChange (question 141): with auth.step_up.each_change, each change set needs a step-up for it (the
// session names the change set), at each risk class, also a low one; a passkey assertion in the approval is enough
// too. The setting is critical; its undo is the old value.
func TestStepUpEachChange(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	on := &raftv1.SetStepUpEachChange{Enabled: true}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(on), n.now)
	if err != nil || rv.Risk != RiskCritical {
		t.Fatalf("risk %v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(on), v2{stepUp: true})))

	// A low change: the session alone, or a step-up for another change set, is refused.
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{stepUp: true})), "step-up for this change set")
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{stepUp: true,
		editSession: func(s *signv1.Session) { s.StepUpChangeSet = make([]byte, 32) }})), "step-up for this change set")
	// With the step-up for this change set (its hash is in the session).
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{stepUp: true, sessionForCS: true})))
	if u := n.lastUndo(); len(u) != 1 {
		t.Errorf("undo %v", u)
	}
	// Off again (critical, with the step-up for it): a lowering of the approval requirements (plan 50) waits 72 hours
	// of the voters; then the session is enough again.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetStepUpEachChange{}), v2{stepUp: true, sessionForCS: true})))
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(n.group("web")), v2{stepUp: true})), "step-up for this change set")
	mustApply(t, n.apply(n.backupStep(n.now+73*3600_000)))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("web")), v2{stepUp: true})))
}
