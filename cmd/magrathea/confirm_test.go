//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// Question 581 (CLI-14, plan 67 B23): a critical change that no second approver and no step-up question at this
// change confirm needs the name of its object typed after y; four-eyes or a step-up replaces this dialog.
func TestConfirmByRisk(t *testing.T) {
	crit := apiv1.RiskClass_RISK_CLASS_CRITICAL
	alone := &apiv1.Effects{RiskClass: crit, Requirement: &raftv1.ApprovalRequirement{StepUp: "login"}}
	for _, c := range []struct {
		name   string
		e      *apiv1.Effects
		object string
		input  string
		ok     bool
		typed  bool
	}{
		{"high: y", &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_HIGH}, "alice", "y\n", true, false},
		{"critical alone: the name", alone, "alice", "y\nalice\n", true, true},
		{"critical alone: a wrong name", alone, "alice", "y\nbob\n", false, true},
		{"critical alone: only y", alone, "alice", "y\n", false, true},
		{"critical, no: nothing", alone, "alice", "n\n", false, false},
		{"critical, four-eyes", &apiv1.Effects{RiskClass: crit, SecondOwner: true}, "alice", "y\n", true, false},
		{"critical, two approvers", &apiv1.Effects{RiskClass: crit,
			Requirement: &raftv1.ApprovalRequirement{StepUp: "login", Approvers: 1}}, "alice", "y\n", true, false},
		{"critical, a step-up at this change", &apiv1.Effects{RiskClass: crit,
			Requirement: &raftv1.ApprovalRequirement{StepUp: "each-change"}}, "alice", "y\n", true, false},
		{"critical, a passkey", &apiv1.Effects{RiskClass: crit,
			Requirement: &raftv1.ApprovalRequirement{StepUp: "passkey"}}, "alice", "y\n", true, false},
	} {
		var errb bytes.Buffer
		err := confirmChange(c.e, strings.NewReader(c.input), &errb, c.object)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if typed := strings.Contains(errb.String(), "Type the name alice"); typed != c.typed {
			t.Errorf("%s: the question of the name %v: %q", c.name, typed, errb.String())
		}
	}
}

// The object of an admin command is its last argument that is not a fixed word (on, off); without one, yes.
func TestChangeObject(t *testing.T) {
	for _, c := range []struct {
		args  []string
		fixed []string
		want  string
	}{
		{[]string{"alice"}, nil, "alice"},
		{[]string{"n1", "on"}, []string{"on", "off"}, "n1"},
		{[]string{"on"}, []string{"on", "off"}, "yes"},
		{nil, nil, "yes"},
	} {
		if got := changeObject(c.args, c.fixed); got != c.want {
			t.Errorf("%v: %q, want %q", c.args, got, c.want)
		}
	}
}

// TestConfirmRollbackCritical (S-538): change rollback makes an own change set; a critical one without a second
// approver and without a step-up question needs the revision number typed after y, as the other commands. The
// approval of the change set of another person (change approve) asks only y.
func TestConfirmRollbackCritical(t *testing.T) {
	alone := &apiv1.Effects{RiskClass: apiv1.RiskClass_RISK_CLASS_CRITICAL,
		Requirement: &raftv1.ApprovalRequirement{StepUp: "login"}}
	obj := changeLeafObject("rollback", []string{"41"})
	var errb bytes.Buffer
	if err := confirmChange(alone, strings.NewReader("y\n"), &errb, obj); err == nil ||
		!strings.Contains(errb.String(), "Type the name 41") {
		t.Errorf("rollback, only y: %v %q", err, errb.String())
	}
	if err := confirmChange(alone, strings.NewReader("y\n41\n"), &errb, obj); err != nil {
		t.Errorf("rollback, the revision typed: %v", err)
	}
	for _, verb := range []string{"approve", "reject", "show"} {
		if got := changeLeafObject(verb, []string{"chg_1"}); got != "" {
			t.Errorf("%s: object %q, want none", verb, got)
		}
	}
}
