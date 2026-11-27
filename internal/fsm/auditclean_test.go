package fsm

import (
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestAuditEventsClean (F32 of the security review of 0.11.0): an audit event of a node (also of a manipulated one,
// or an old event of the local log) brings no control characters into the replicated audit log. With the feature
// gate, the FSM stores the clean text (it does not refuse the batch: an old local log would never replicate).
func TestAuditEventsClean(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	event := func(actor string) *raftv1.AuditEvent {
		id, _ := ids.New(ids.AuditEvent, time.UnixMilli(n.now))
		return &raftv1.AuditEvent{Id: id, TimeMs: n.now, NodeId: node, Actor: actor, Action: "login.failed",
			Target: "dev\x1b[0m"}
	}
	actorOf := func(e *raftv1.AuditEvent) string {
		var a, tg string
		if err := n.db.QueryRow(`SELECT actor, target FROM audit_events WHERE id = ?`, e.GetId()).Scan(&a, &tg); err != nil {
			t.Fatal(err)
		}
		return a + "|" + tg
	}
	old := event("login:\x1b[2Jbob\napproved")
	mustApply(t, n.apply(n.audit(n.f.node, old)))
	if !strings.Contains(actorOf(old), "\x1b") {
		t.Fatal("without the gate: the old result")
	}
	n.enableAll()
	e := event("login:\x1b[2Jbob\napproved")
	mustApply(t, n.apply(n.audit(n.f.node, e)))
	if got := actorOf(e); got != `login:\x1b[2Jbob\x0aapproved|dev\x1b[0m` {
		t.Fatalf("stored %q", got)
	}
}
