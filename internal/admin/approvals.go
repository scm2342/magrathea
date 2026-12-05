package admin

// The approval requirements of each risk class (plan 50): the lines of the status and the edit of one class.

import (
	"fmt"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// ApprovalClasses are the risk classes of the table, in order.
var ApprovalClasses = []string{"low", "medium", "high", "critical"}

// The values of the parts, weak to strong.
var (
	ApprovalStepUps = []string{"none", "login", "each-change", "passkey"}
	ApprovalRoles   = []string{"admin-or-owner", "owner"}
)

// ApprovalClass returns the requirement of the class (name) in t; nil for an unknown name.
func ApprovalClass(t *raftv1.ApprovalRequirements, name string) *raftv1.ApprovalRequirement {
	switch name {
	case "low":
		return t.GetLow()
	case "medium":
		return t.GetMedium()
	case "high":
		return t.GetHigh()
	case "critical":
		return t.GetCritical()
	}
	return nil
}

func index(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// EditApprovals returns a copy of t with the class changed by edit, and the classes above it made at least as strong
// (a higher class is never weaker than a lower one: plan 50 §2).
func EditApprovals(t *raftv1.ApprovalRequirements, class string, edit func(*raftv1.ApprovalRequirement)) (*raftv1.ApprovalRequirements, error) {
	out := proto.Clone(t).(*raftv1.ApprovalRequirements)
	q := ApprovalClass(out, class)
	if q == nil {
		return nil, fmt.Errorf("admin: the class %q (low, medium, high or critical)", class)
	}
	edit(q)
	below := q
	for _, name := range ApprovalClasses[index(ApprovalClasses, class)+1:] {
		c := ApprovalClass(out, name)
		if index(ApprovalStepUps, c.GetStepUp()) < index(ApprovalStepUps, below.GetStepUp()) {
			c.StepUp = below.GetStepUp()
		}
		if index(ApprovalStepUps, c.GetApproverStepUp()) < index(ApprovalStepUps, below.GetApproverStepUp()) {
			c.ApproverStepUp = below.GetApproverStepUp()
		}
		if c.GetApprovers() < below.GetApprovers() {
			c.Approvers = below.GetApprovers()
		}
		if index(ApprovalRoles, c.GetApproverRole()) < index(ApprovalRoles, below.GetApproverRole()) {
			c.ApproverRole = below.GetApproverRole()
		}
		below = c
	}
	return out, nil
}

// ApprovalRow is one class of the table in words.
func ApprovalRow(name string, q *raftv1.ApprovalRequirement) string {
	return fmt.Sprintf("%-9s step-up %-12s approvers %d (%s, step-up %s)", name, q.GetStepUp(), q.GetApprovers(),
		q.GetApproverRole(), q.GetApproverStepUp())
}

// ApprovalLines are the lines of `admin approvals show`.
func ApprovalLines(st *apiv1.GetApprovalsResponse, now time.Time) []string {
	out := []string{"The approval requirements of each risk class:"}
	for _, name := range ApprovalClasses {
		out = append(out, "  "+ApprovalRow(name, ApprovalClass(st.GetActive(), name)))
	}
	out = append(out, fmt.Sprintf("Waiting time of a lowering: %s", time.Duration(st.GetActive().GetWaitingMs())*time.Millisecond))
	out = append(out, "Approvers at high and critical: 1 applies only when the network has two or more owners and admins.")
	if p := st.GetPending(); p != nil {
		until := time.UnixMilli(st.GetPendingUntilMs())
		out = append(out, fmt.Sprintf("A LOWERING WAITS until %s (in %s; change set %s). Each owner or admin can cancel it "+
			"alone: magrathea admin approvals cancel", until.UTC().Format(time.RFC3339), until.Sub(now).Round(time.Minute),
			st.GetPendingChangeSetId()))
		for _, name := range ApprovalClasses {
			out = append(out, "  "+ApprovalRow(name, ApprovalClass(p, name)))
		}
		out = append(out, fmt.Sprintf("  waiting time %s", time.Duration(p.GetWaitingMs())*time.Millisecond))
	}
	for _, p := range st.GetProblems() {
		out = append(out, "Warning: "+p)
	}
	if !st.GetEnabled() {
		out = append(out, "The table can change when all server nodes have the feature check/approval-requirements.")
	}
	return out
}
