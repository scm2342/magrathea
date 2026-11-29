package mobile

import (
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestOpTexts (release 0.17): the short text of an operation in the list of proposals.
func TestOpTexts(t *testing.T) {
	got := opTexts([]*raftv1.Operation{admin.Op(&raftv1.ApproveDevice{DeviceId: "dev_1"}),
		admin.Op(&raftv1.SetPolicy{Text: "allow from any to any icmp"}), {}})
	want := []string{"ApproveDevice (device_id=dev_1)", "SetPolicy (text=allow from any to any icmp)", "unknown operation"}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %q, want %q", i, got[i], want[i])
		}
	}
}

// TestNeedsStepUp: medium and higher without a valid step-up; each change set with auth.step_up.each_change.
func TestNeedsStepUp(t *testing.T) {
	now := time.Now()
	medium := &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_MEDIUM}
	low := &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_LOW}
	fresh := &apiv1.WhoAmIResponse{Session: &signv1.Session{StepUpUntilMs: now.Add(5 * time.Minute).UnixMilli()}}
	old := &apiv1.WhoAmIResponse{Session: &signv1.Session{StepUpUntilMs: now.Add(10 * time.Second).UnixMilli()}}
	each := &apiv1.WhoAmIResponse{StepUpEachChange: true, Session: fresh.GetSession()}
	for _, c := range []struct {
		e    *apiv1.Effects
		who  *apiv1.WhoAmIResponse
		want bool
	}{{low, old, false}, {medium, fresh, false}, {medium, old, true}, {low, each, true}} {
		if got := needsStepUp(c.e, c.who, now); got != c.want {
			t.Errorf("%v %v: %v", c.e.GetRiskClass(), c.who, got)
		}
	}
}
