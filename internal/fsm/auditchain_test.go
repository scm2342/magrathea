package fsm

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/ids"
)

// chainOf returns the events of the state in the order of their numbers.
func (n *adminNet) chainOf() []auditchain.Linked {
	n.t.Helper()
	rows, err := n.db.Query(`SELECT id, time_ms, node_id, actor, action, target, coalesce(details, x''), seq,
		coalesce(prev_hash, x''), hash FROM audit_events WHERE seq IS NOT NULL ORDER BY seq`)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditchain.Linked
	for rows.Next() {
		var l auditchain.Linked
		if err := rows.Scan(&l.ID, &l.TimeMs, &l.NodeID, &l.Actor, &l.Action, &l.Target, &l.Details, &l.Seq, &l.Prev, &l.Hash); err != nil {
			n.t.Fatal(err)
		}
		if len(l.Prev) == 0 {
			l.Prev = nil
		}
		if len(l.Details) == 0 {
			l.Details = nil
		}
		out = append(out, l)
	}
	return out
}

// TestAuditChain (F22 of plan 30): with the feature, each new event gets the next number and the hash of the chain
// (in the order of the log, the same on each node); a known event changes nothing; an event far after the time of
// its entry is refused.
func TestAuditChain(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node := n.f.manifest.GetNodes()[0].GetId()
	event := func(action string, ms int64, details []byte) *raftv1.AuditEvent {
		id, _ := ids.New(ids.AuditEvent, time.UnixMilli(ms))
		return &raftv1.AuditEvent{Id: id, TimeMs: ms, NodeId: node, Actor: "usr_x", Action: action, Target: "ses_y",
			Details: details}
	}
	a := event("login", n.now, []byte(`{"source":"192.0.2.1"}`))
	mustApply(t, n.apply(n.audit(n.f.node, a, event("logout", n.now+1, nil))))
	mustApply(t, n.apply(n.audit(n.f.node, a, event("login", n.now+2, nil)))) // a again: ignored
	c := n.chainOf()
	if len(c) != 3 || c[0].Seq != 1 || c[2].Seq != 3 || c[0].Prev != nil {
		t.Fatalf("chain %+v", c)
	}
	if links, err := auditchain.Verify(c); err != nil || links != 2 {
		t.Fatalf("verify: %d %v", links, err)
	}
	var head uint64
	if err := n.db.QueryRow(`SELECT head_seq FROM audit_chain`).Scan(&head); err != nil || head != 3 {
		t.Errorf("head %d %v", head, err)
	}
	// An event one day after the time of its entry (a node with a wrong clock, or a compromised one).
	wantReject(t, n.apply(n.audit(n.f.node, event("login", n.now+24*time.Hour.Milliseconds(), nil))), "after the time")
}
