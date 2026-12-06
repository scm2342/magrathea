package admin

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestStepUpOfRequirement (S-171, SR-2026-12-06): the frontends decide the step-up of the author and of an approver
// from the requirement of the node; without it (an older node), from the old settings.
func TestStepUpOfRequirement(t *testing.T) {
	high := apiv1.RiskClass_RISK_CLASS_HIGH
	e := &apiv1.Effects{RiskClass: high, Requirement: &raftv1.ApprovalRequirement{StepUp: "passkey", Approvers: 1,
		ApproverStepUp: "login"}}
	if !NeedsPasskey(e, true, "webauthn-high") || NeedsPasskey(e, false, "webauthn-high") {
		t.Error("the passkey of the author, the login of the approver")
	}
	if !NeedsStepUp(e, false) || NeedsStepUpForChange(e, false, false) || NeedsStepUpForChange(e, true, false) {
		t.Error("the step-up of the approver: a login, not for this change set; the author: the passkey is the step-up")
	}
	each := &apiv1.Effects{RiskClass: high, Requirement: &raftv1.ApprovalRequirement{StepUp: "each-change",
		ApproverStepUp: "login"}}
	if !NeedsStepUpForChange(each, true, false) || NeedsStepUpForChange(each, false, false) {
		t.Error("each-change of the author, not of the approver")
	}
	medium := &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_MEDIUM,
		Requirement: &raftv1.ApprovalRequirement{StepUp: "passkey", ApproverStepUp: "passkey"}}
	if !NeedsPasskey(medium, true, "any") {
		t.Error("a passkey of the table at medium (the old policy can not say it)")
	}
	low := &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW, Requirement: &raftv1.ApprovalRequirement{StepUp: "login"}}
	if !NeedsStepUp(low, true) {
		t.Error("a login step-up of the table at low")
	}
	old := &apiv1.Effects{RiskClass: high}
	if !NeedsPasskey(old, false, "webauthn-high") || NeedsPasskey(old, false, "webauthn") || !NeedsStepUpForChange(old, true, true) {
		t.Error("an older node: the old settings")
	}
}
