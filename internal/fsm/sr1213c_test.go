package fsm

import (
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestS302ProposalLimitAcrossRevisions (SR-2026-12-13c, A-01): the limit of S-280 counted only the proposals on the
// current revision; a member made a new revision alone (a rename of the own device) and got 10 more each time. The
// rows of the older revisions stayed for all time. Now a new proposal first deletes the dead proposals of the user
// (an older revision: nobody can approve them), and the limit counts all open ones.
func TestS302ProposalLimitAcrossRevisions(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	m := n.addUser("mallory")
	rename := func(s string) []*raftv1.Operation {
		return ops(&raftv1.RenameDevice{DeviceId: m.device, Name: s})
	}
	for round := range 5 {
		for i := range maxUserProposals {
			mustApply(t, n.apply(n.proposeEdit(m, rename(fmt.Sprintf("m%d-%d", round, i)), func(c *raftv1.ChangeSet) { c.Origin = "mcp: x" })))
		}
		wantReject(t, n.apply(n.proposeEdit(m, rename("x99"), nil)), "open proposals")
		mustApply(t, n.apply(n.changeSetV2(m, rename(fmt.Sprintf("bump%d", round)), v2{})))
	}
	var rows int
	if err := n.db.QueryRow(`SELECT count(*) FROM change_sets WHERE author_user_id = ? AND state = 'proposed'`, m.user).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows > maxUserProposals {
		t.Errorf("mallory has %d rows in the state proposed, the limit is %d", rows, maxUserProposals)
	}
}
