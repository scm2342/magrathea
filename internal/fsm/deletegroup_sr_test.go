package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestExportAfterDeleteGroup (S-196, SR-2026-12-09): a group with an exit offer and a group setting is deleted: the
// operation removes them, and the export works (also for rows of a group that an earlier release deleted).
func TestExportAfterDeleteGroup(t *testing.T) {
	n := documentState(t)
	var staff string
	_ = n.db.QueryRow(`SELECT id FROM groups WHERE name = 'staff'`).Scan(&staff)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetPolicy{Text: "allow from group:web to group:web tcp/443\n"}),
		v2{stepUp: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.DeleteGroup{GroupId: staff}), v2{stepUp: true})))
	if _, err := ExportDocument(ctx, n.db, nil); err != nil {
		t.Fatalf("export after DeleteGroup: %v", err)
	}
	var rows int
	if err := n.db.QueryRow(`SELECT (SELECT count(*) FROM exit_offers WHERE target_id = ?1) +
		(SELECT count(*) FROM settings WHERE layer = 'group' AND target_id = ?1)`, staff).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("the rows of the deleted group: %d %v", rows, err)
	}
}
