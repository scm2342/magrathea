package fsm

import (
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestS316WithdrawLoop (S-316, SR-2026-12-14): a member who proposes (version 2, no approval) and withdraws in a
// loop does not grow the state: a new proposal keeps only the newest maxUserProposals withdrawn proposals of the user
// (only the author decided them).
func TestS316WithdrawLoop(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	m := n.addUser("mallory")
	var o []*raftv1.Operation
	for i := range 100 {
		o = append(o, ops(&raftv1.RenameDevice{DeviceId: m.device, Name: fmt.Sprintf("m%d", i)})...)
	}
	const rounds = 30
	for round := range rounds {
		mustApply(t, n.apply(n.proposeEdit(m, o, func(c *raftv1.ChangeSet) { c.Origin = fmt.Sprintf("mcp: %d", round) })))
		var id string
		if err := n.db.QueryRow(`SELECT id FROM change_sets WHERE author_user_id = ? AND state = 'proposed'`, m.user).Scan(&id); err != nil {
			t.Fatal(err)
		}
		mustApply(t, n.apply(n.decide(m, id, raftv1.Approval_DECISION_REJECT, false, n.now)))
	}
	var rows, approvals int
	if err := n.db.QueryRow(`SELECT count(*) FROM change_sets WHERE author_user_id = ?`, m.user).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := n.db.QueryRow(`SELECT count(*) FROM change_set_approvals WHERE user_id = ?`, m.user).Scan(&approvals); err != nil {
		t.Fatal(err)
	}
	if rows > maxUserProposals+1 || approvals > maxUserProposals+1 {
		t.Errorf("after %d rounds of propose and withdraw: %d change sets and %d approvals of the user, want at most %d",
			rounds, rows, approvals, maxUserProposals+1)
	}
}
