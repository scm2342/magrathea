package fsm

import (
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) audit(by sign.Signer, events ...*raftv1.AuditEvent) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecordAuditEvents{Events: events}, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_AUDIT_EVENTS,
		Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

func TestRecordAuditEvents(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	id := func() string { s, _ := ids.New(ids.AuditEvent, time.UnixMilli(1_800_000_000_000)); return s }
	event := func(id string) *raftv1.AuditEvent {
		return &raftv1.AuditEvent{Id: id, TimeMs: 1_800_000_000_000, NodeId: node, Actor: "usr_x", Action: "login",
			Target: "ses_y", Details: []byte(`{"source":"192.0.2.1"}`)}
	}
	with := func(f func(e *raftv1.AuditEvent)) *raftv1.AuditEvent { e := event(id()); f(e); return e }

	wantReject(t, n.apply(n.audit(n.owner.key, event(id()))), "signature")
	wantReject(t, n.apply(n.audit(n.f.node)), "0 events")
	for name, e := range map[string]*raftv1.AuditEvent{
		"ID":                {Id: "dev_x", TimeMs: 1, NodeId: node, Action: "login"},
		"is not the signer": with(func(e *raftv1.AuditEvent) { e.NodeId = "nod_other" }),
		"time":              with(func(e *raftv1.AuditEvent) { e.TimeMs = 0 }),
		"action":            with(func(e *raftv1.AuditEvent) { e.Action = "" }),
		"actor":             with(func(e *raftv1.AuditEvent) { e.Actor = strings.Repeat("a", 257) }),
		"details":           with(func(e *raftv1.AuditEvent) { e.Details = []byte("{not json") }),
	} {
		wantReject(t, n.apply(n.audit(n.f.node, e)), name)
	}
	if c := count(t, n.db, "audit_events"); c != 0 {
		t.Fatalf("%d events after rejections", c)
	}

	// Two events, one without details; the same event again changes nothing.
	a, b := event(id()), with(func(e *raftv1.AuditEvent) { e.Details = nil })
	mustApply(t, n.apply(n.audit(n.f.node, a, b)))
	a2 := proto.Clone(a).(*raftv1.AuditEvent)
	a2.Action = "other"
	mustApply(t, n.apply(n.audit(n.f.node, a2)))
	if c := count(t, n.db, "audit_events"); c != 2 {
		t.Errorf("%d events", c)
	}
	var action string
	var details []byte
	if err := n.db.QueryRow(`SELECT action, details FROM audit_events WHERE id = ?`, a.GetId()).Scan(&action, &details); err != nil ||
		action != "login" || string(details) != `{"source":"192.0.2.1"}` {
		t.Errorf("%q %q %v: the first record stays", action, details, err)
	}
}
