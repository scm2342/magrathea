package fsm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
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
	chained, err := a.enabled(ctx, featureAuditChain)
	if err != nil {
		return err
	}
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
		if chained && a.sealed && e.GetTimeMs() > a.env.GetSubmittedMs()+timeToleranceMs {
			return reject("event %d: time %d after the time of its entry (%d) plus the tolerance", i, e.GetTimeMs(),
				a.env.GetSubmittedMs())
		}
		res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO audit_events (id, network_id, time_ms, node_id, actor,
			action, target, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			e.GetId(), net.id, e.GetTimeMs(), e.GetNodeId(), actor, action, target, details)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 || !chained {
			if err != nil {
				return err
			}
			continue // a known event, or the chain is not on yet
		}
		if err := chainEvent(ctx, a, net.id, auditchain.Event{ID: e.GetId(), TimeMs: e.GetTimeMs(), NodeID: e.GetNodeId(),
			Actor: actor, Action: action, Target: target, Details: e.GetDetails()}); err != nil {
			return err
		}
	}
	return nil
}

// chainEvent gives a new event the next number of the chain and its hash (F22; internal/auditchain).
func chainEvent(ctx context.Context, a *apply, networkID string, e auditchain.Event) error {
	var seq uint64
	var prev []byte
	err := a.tx.QueryRowContext(ctx, `SELECT head_seq, head_hash FROM audit_chain WHERE network_id = ?`, networkID).
		Scan(&seq, &prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(e.Details) == 0 {
		e.Details = nil
	}
	h := auditchain.Hash(prev, e)
	seq++
	if _, err := a.tx.ExecContext(ctx, `UPDATE audit_events SET seq = ?, prev_hash = ?, hash = ? WHERE id = ?`,
		seq, prev, h, e.ID); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO audit_chain (network_id, head_seq, head_hash) VALUES (?, ?, ?)
		ON CONFLICT (network_id) DO UPDATE SET head_seq = excluded.head_seq, head_hash = excluded.head_hash`,
		networkID, seq, h)
	return err
}

// The retention of the audit log (F22, F36 of the security review): at least 30 days, the default 365 days.
const (
	MinAuditRetention     = 30 * 24 * time.Hour
	DefaultAuditRetention = 365 * 24 * time.Hour
)

// applyPruneAudit deletes the audit events that are older than the retention (F22, F36 of the security review).
// The time is that of a freshness statement of a majority of the voters (internal/freshness), not the clock of
// the node that submits it: one node can not delete the history. With S the newest sequence number of an event
// before the cut, the events up to S go, and audit_chain keeps S and its hash as the anchor: the first remaining
// event links to the anchor, and the rest of the chain stays checkable. The events from before the hash chain
// (without a number) go by their time.
func applyPruneAudit(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.PruneAudit{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed PruneAudit")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	at, err := freshness.Verify(p.GetFreshness(), a.cfg.NetworkFingerprint, chain.Current())
	if err != nil {
		return reject("the freshness statement: %v", err)
	}
	retention, err := auditRetention(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	cut := at.UnixMilli() - retention
	var last sql.NullInt64
	if err := a.tx.QueryRowContext(ctx, `SELECT max(seq) FROM audit_events WHERE network_id = ? AND seq IS NOT NULL
		AND time_ms < ?`, net.id, cut).Scan(&last); err != nil {
		return err
	}
	if last.Valid {
		var hash []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT hash FROM audit_events WHERE network_id = ? AND seq = ?`, net.id,
			last.Int64).Scan(&hash); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM audit_events WHERE network_id = ? AND seq <= ?`, net.id,
			last.Int64); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE audit_chain SET anchor_seq = ?, anchor_hash = ?
			WHERE network_id = ? AND anchor_seq < ?`, last.Int64, hash, net.id, last.Int64); err != nil {
			return err
		}
	}
	_, err = a.tx.ExecContext(ctx, `DELETE FROM audit_events WHERE network_id = ? AND seq IS NULL AND time_ms < ?`,
		net.id, cut)
	return err
}

// auditRetention returns the retention of the audit log in milliseconds.
func auditRetention(ctx context.Context, q querier, networkID string) (int64, error) {
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT audit_retention_ms FROM networks WHERE id = ?`, networkID).Scan(&ms)
	return ms, err
}

// setAuditRetention sets the retention of the audit log (operation 43).
func (c *changeSet) setAuditRetention(ctx context.Context, o *raftv1.SetAuditRetention) error {
	if err := c.require(rolesAdmin, "SetAuditRetention"); err != nil {
		return err
	}
	if o.GetRetentionMs() < MinAuditRetention.Milliseconds() {
		return reject("SetAuditRetention: the retention must be at least 30 days")
	}
	return c.exec(ctx, `UPDATE networks SET audit_retention_ms = ? WHERE id = ?`, o.GetRetentionMs(), c.net.id)
}

// applyCheckpoint accepts the request of a node for a checkpoint (ADR-0046); Apply sets Result.Checkpoint.
func applyCheckpoint(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	if err := proto.Unmarshal(a.env.GetPayload(), &raftv1.Checkpoint{}); err != nil {
		return reject("malformed Checkpoint")
	}
	return nil
}
