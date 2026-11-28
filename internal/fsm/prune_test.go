package fsm

import (
	"bytes"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) prune(by sign.Signer, statement *raftv1.PruneAudit) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, statement, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_PRUNE_AUDIT,
		Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

// TestPruneAudit (F22, F36 of plan 30): the retention deletes the events up to the newest one before the time of
// a freshness statement of the voters minus the retention; the anchor keeps the chain checkable. A statement that
// the voters did not sign changes nothing.
func TestPruneAudit(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node := n.f.manifest.GetNodes()[0].GetId()
	day := 24 * time.Hour.Milliseconds()
	event := func(ms int64) *raftv1.AuditEvent {
		id, _ := ids.New(ids.AuditEvent, time.UnixMilli(ms))
		return &raftv1.AuditEvent{Id: id, TimeMs: ms, NodeId: node, Actor: "usr_x", Action: "login", Target: "ses_y"}
	}
	// Four events: 400, 399 and 10 days ago, and now (the entries have the time now: the seal refuses an entry older
	// than the state).
	base := n.now
	for _, age := range []int64{400, 399, 10, 0} {
		mustApply(t, n.apply(n.audit(n.f.node, event(base-age*day))))
	}
	var version uint64
	if err := n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	statement := func(by sign.Signer, ms int64) *raftv1.PruneAudit {
		body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(ms)))
		s, _ := sign.Sign(sign.PurposeFreshness, body, by)
		return &raftv1.PruneAudit{Freshness: s}
	}
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.prune(n.f.node, statement(other, base))), "freshness")
	if c := count(t, n.db, "audit_events"); c != 4 {
		t.Fatalf("%d events after a refused statement", c)
	}
	mustApply(t, n.apply(n.prune(n.f.node, statement(n.f.node, base))))
	c := n.chainOf()
	if len(c) != 2 || c[0].Seq != 3 {
		t.Fatalf("after the retention of 365 days: %+v", c)
	}
	var anchorSeq uint64
	var anchor []byte
	if err := n.db.QueryRow(`SELECT anchor_seq, anchor_hash FROM audit_chain`).Scan(&anchorSeq, &anchor); err != nil ||
		anchorSeq != 2 || !bytes.Equal(anchor, c[0].Prev) {
		t.Fatalf("anchor %d %x, first prev %x, %v", anchorSeq, anchor, c[0].Prev, err)
	}
	if _, err := auditchain.Verify(c); err != nil {
		t.Error(err)
	}
	// A shorter retention: an operation, risk high.
	op := &raftv1.SetAuditRetention{RetentionMs: 7 * day}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op), nil)), "30 days")
	op.RetentionMs = 30 * day
	if r := (&changeSet{net: &network{}}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetAuditRetention{
		SetAuditRetention: op}}}); r != RiskHigh {
		t.Errorf("risk of a shorter retention: %v", r)
	}
}
