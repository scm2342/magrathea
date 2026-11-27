package fsm

import (
	"crypto/sha256"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestHumanApprovalOfProposals (F31 of the security review of 0.11.0): a process of the user (an AI agent with MCP
// and a shell) can propose and then approve with the session file. With the feature gate, the approval of a
// proposal with an origin (MCP) needs a step-up for this change set, also for the risk class low.
func TestHumanApprovalOfProposals(t *testing.T) {
	n := newAdminNet(t)
	approve := raftv1.Approval_DECISION_APPROVE
	hashOf := func(id string) []byte {
		var raw []byte
		if err := n.db.QueryRow(`SELECT hash FROM change_sets WHERE id = ?`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Without the gate: the session alone (the old result).
	data, id := n.proposeBare(n.owner, ops(n.group("old")), 2, "mcp: agent")
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.decide(n.owner, id, approve, false, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("without the gate: %s", n.state(id))
	}

	n.enableAll()
	data, id = n.proposeBare(n.owner, ops(n.group("ai")), 2, "mcp: agent")
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(n.decide(n.owner, id, approve, false, n.now)), "step-up for this change set")
	wantReject(t, n.apply(n.decide(n.owner, id, approve, true, n.now)), "step-up for this change set")
	other := sha256.Sum256([]byte("another change set"))
	wantReject(t, n.apply(n.decideWith(n.owner, id, approve, func(s *signv1.Session) { s.StepUpChangeSet = other[:] }, n.now)),
		"step-up for this change set")
	h := hashOf(id)
	wantReject(t, n.apply(n.decideWith(n.owner, id, approve, func(s *signv1.Session) {
		s.StepUpChangeSet, s.StepUpUntilMs = h, n.now-1
	}, n.now)), "step-up")
	mustApply(t, n.apply(n.decideWith(n.owner, id, approve, func(s *signv1.Session) { s.StepUpChangeSet = h }, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("with the step-up for the change set: %s", n.state(id))
	}

	// A change set without an origin (a human with the CLI): as before.
	data, id = n.propose(n.owner, ops(n.group("human")), v2{})
	mustApply(t, n.apply(data))
	if n.state(id) != "applied" {
		t.Fatalf("a change set without an origin: %s", n.state(id))
	}
}
