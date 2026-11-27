package fsm

import (
	"context"
	"encoding/json"
	"github.com/scm2342/magrathea/internal/textsafe"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// Limits of RecordAuditEvents (plans/15).
const (
	MaxAuditEventsBatch = 1000
	maxAuditField       = 256
	MaxAuditDetails     = 4096
)

// applyRecordAuditEvents records a batch of the local audit log of the signing node (plans/11, plans/15). A node
// reports only its own events. An event with a known ID is ignored (the first record stays).
func applyRecordAuditEvents(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordAuditEvents{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordAuditEvents")
	}
	if n := len(p.GetEvents()); n == 0 || n > MaxAuditEventsBatch {
		return reject("%d events in the batch (1 to %d)", n, MaxAuditEventsBatch)
	}
	// F32 of the security review: with the feature gate, the text fields without control characters. A change of
	// textsafe.Clean changes the state: it needs a new feature gate.
	clean, err := a.enabled(ctx, featureCleanAudit)
	if err != nil {
		return err
	}
	for i, e := range p.GetEvents() {
		switch {
		case !ids.Valid(ids.AuditEvent, e.GetId()):
			return reject("event %d: ID %q", i, e.GetId())
		case e.GetNodeId() != a.env.GetSigner():
			return reject("event %d: node %q is not the signer", i, e.GetNodeId())
		case e.GetTimeMs() <= 0:
			return reject("event %d: time", i)
		case e.GetAction() == "" || len(e.GetAction()) > maxAuditField || len(e.GetActor()) > maxAuditField ||
			len(e.GetTarget()) > maxAuditField:
			return reject("event %d: action, actor or target", i)
		case len(e.GetDetails()) > MaxAuditDetails || (len(e.GetDetails()) > 0 && !json.Valid(e.GetDetails())):
			return reject("event %d: details", i)
		}
		var details any
		if len(e.GetDetails()) > 0 {
			details = e.GetDetails()
		}
		actor, action, target := e.GetActor(), e.GetAction(), e.GetTarget()
		if clean {
			actor, action, target = textsafe.Clean(actor), textsafe.Clean(action), textsafe.Clean(target)
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO audit_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			e.GetId(), net.id, e.GetTimeMs(), e.GetNodeId(), actor, action, target, details); err != nil {
			return err
		}
	}
	return nil
}
