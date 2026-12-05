package fsm

// RECORD_BACKUP (release 0.37, plan 44 §3.5, §3.9): the records of the uploads of the leader and of the checks of a
// second node, the event backup.failed, and the alert alert.backup_missing.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// The values of a record.
const (
	RecordUpload    = "upload"
	RecordCheck     = "check"
	ReasonMissing   = "missing" // a check: the object is not on the target, or has another size
	maxBackupRecs   = 50
	failedEventGap  = 24 * 60 * 60 * 1000 // ms: at most one event backup.failed each 24 hours for a target
	maxBackupObject = 512
	backupRunGap    = 10 * 60 * 1000 // ms: the time between two requests of admin backup run (S-150)
)

// backupReasons are the fixed reasons of a failed record (internal/egress, and missing of a check).
var backupReasons = []string{"attestations", "auth", "connect", "credentials", "refused", "server", "size", "tls",
	ReasonMissing}

var backupObjectName = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// BackupRecord is a record of an upload or a check.
type BackupRecord struct {
	TargetID, Kind, Result, Reason  string
	Revision, LastIndex, Checkpoint uint64
	TimeMs                          int64
	NodeID, Object                  string
	Size                            uint64
	SHA256                          []byte
}

// applyRecordBackup is the node command RECORD_BACKUP: only an active voter; the time of the command (fresh,
// notAhead: S-69); only for an applied target (not a change that waits).
func applyRecordBackup(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	var role string
	if err := a.tx.QueryRowContext(ctx, `SELECT role FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&role); err != nil {
		return err
	}
	if role != "voter" {
		return reject("RecordBackup: the node %s is not a voter", a.env.GetSigner())
	}
	p := &raftv1.RecordBackup{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordBackup")
	}
	switch {
	case p.GetKind() != RecordUpload && p.GetKind() != RecordCheck:
		return reject("RecordBackup: the kind %q", p.GetKind())
	case p.GetResult() == "ok" && p.GetReason() != "":
		return reject("RecordBackup: a reason without a failure")
	case p.GetResult() == "failed" && !slices.Contains(backupReasons, p.GetReason()):
		return reject("RecordBackup: the reason %q", p.GetReason())
	case p.GetResult() != "ok" && p.GetResult() != "failed":
		return reject("RecordBackup: the result %q", p.GetResult())
	case p.GetTimeMs() <= 0:
		return reject("RecordBackup: no time")
	case len(p.GetObject()) > maxBackupObject || (p.GetObject() != "" && (!backupObjectName.MatchString(p.GetObject()) ||
		slices.Contains(strings.Split(p.GetObject(), "/"), ".."))): // A-09: no ".." segment
		return reject("RecordBackup: the object name")
	case len(p.GetSha256()) != 0 && len(p.GetSha256()) != 32:
		return reject("RecordBackup: the hash")
	case p.GetResult() == "ok" && p.GetObject() == "":
		return reject("RecordBackup: a good record without an object")
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	if err := a.notAhead(p.GetTimeMs()); err != nil {
		return err
	}
	var name, kind string
	var failedEvent int64
	err = a.tx.QueryRowContext(ctx, `SELECT name, kind, failed_event_ms FROM backup_targets WHERE network_id = ? AND id = ?`,
		net.id, p.GetTargetId()).Scan(&name, &kind, &failedEvent)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("RecordBackup: no applied target %s", p.GetTargetId())
	}
	if err != nil {
		return err
	}
	if p.GetKind() == RecordCheck && kind == TargetSpool {
		return reject("RecordBackup: the spool can not be checked from another node")
	}
	// S-147 (SR-2026-12-05b): a good upload is a new file: its name has its revision and index, the index is after the
	// newest good upload of the target and not after this entry. Else one voter could record an old object again,
	// and the leader would make no backup, without an alert.
	if p.GetKind() == RecordUpload && p.GetResult() == "ok" {
		if !strings.HasSuffix(p.GetObject(), fmt.Sprintf("-r%d-i%d.mgbackup", p.GetRevision(), p.GetLastIndex())) {
			return reject("RecordBackup: the object name does not have the revision and the index of the record")
		}
		if p.GetLastIndex() > a.index {
			return reject("RecordBackup: the last index %d is after the entry %d", p.GetLastIndex(), a.index)
		}
		good, ok, err := LastGoodBackup(ctx, a.tx, net.id, p.GetTargetId())
		if err != nil {
			return err
		}
		if ok && p.GetLastIndex() <= good.LastIndex {
			return reject("RecordBackup: the last index %d is not higher than the newest good upload (%d)", p.GetLastIndex(),
				good.LastIndex)
		}
	}
	var prev sql.NullString
	if err := a.tx.QueryRowContext(ctx, `SELECT result FROM backup_records WHERE network_id = ? AND target_id = ? AND kind = ?
		ORDER BY seq DESC LIMIT 1`, net.id, p.GetTargetId(), RecordUpload).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO backup_records (network_id, target_id, seq, kind, result, reason, revision,
		last_index, checkpoint_index, time_ms, node_id, object, size, sha256) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		net.id, p.GetTargetId(), a.index, p.GetKind(), p.GetResult(), p.GetReason(), p.GetRevision(), p.GetLastIndex(),
		p.GetCheckpointIndex(), p.GetTimeMs(), a.env.GetSigner(), p.GetObject(), p.GetSize(), p.GetSha256()); err != nil {
		return err
	}
	// The newest good upload of each target and the last 50 records stay.
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM backup_records WHERE network_id = ? AND target_id = ? AND seq NOT IN (
		SELECT seq FROM backup_records WHERE network_id = ? AND target_id = ? ORDER BY seq DESC LIMIT ?) AND seq != coalesce((
		SELECT max(seq) FROM backup_records WHERE network_id = ? AND target_id = ? AND kind = 'upload' AND result = 'ok'), -1)`,
		net.id, p.GetTargetId(), net.id, p.GetTargetId(), maxBackupRecs, net.id, p.GetTargetId()); err != nil {
		return err
	}
	target := WebhookObject{Type: pendingTarget, ID: p.GetTargetId(), Name: name, Verified: true}
	node := WebhookObject{Type: "node", ID: a.env.GetSigner(), Verified: true}
	switch {
	case p.GetKind() == RecordUpload && p.GetResult() == "ok":
		_, err = a.tx.ExecContext(ctx, `UPDATE backup_targets SET failed_event_ms = 0 WHERE id = ?`, p.GetTargetId())
		return err
	case p.GetKind() == RecordUpload:
		// The first failure after a good upload (or the first one), then at most one event each 24 hours.
		if prev.String == "failed" && failedEvent != 0 && p.GetTimeMs() < failedEvent+failedEventGap {
			return nil
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE backup_targets SET failed_event_ms = ? WHERE id = ?`, p.GetTimeMs(),
			p.GetTargetId()); err != nil {
			return err
		}
		return webhookEvent(ctx, a, net.id, EventBackupFailed, p.GetTimeMs(), a.env.GetSigner(), target, node,
			WebhookObject{Type: "reason", ID: p.GetReason(), Verified: true})
	case p.GetResult() == "failed" && p.GetReason() == ReasonMissing:
		return webhookEvent(ctx, a, net.id, EventBackupMissing, p.GetTimeMs(), a.env.GetSigner(), target, node,
			WebhookObject{Type: "object", ID: clip64(p.GetObject()), Verified: true})
	}
	return nil
}

// BackupRecords returns the records of a target, the newest first.
func BackupRecords(ctx context.Context, q querier, networkID, targetID string) ([]BackupRecord, error) {
	rows, err := q.QueryContext(ctx, `SELECT target_id, kind, result, reason, revision, last_index, checkpoint_index, time_ms,
		node_id, object, size, sha256 FROM backup_records WHERE network_id = ? AND target_id = ? ORDER BY seq DESC`,
		networkID, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BackupRecord
	for rows.Next() {
		var r BackupRecord
		if err := rows.Scan(&r.TargetID, &r.Kind, &r.Result, &r.Reason, &r.Revision, &r.LastIndex, &r.Checkpoint, &r.TimeMs,
			&r.NodeID, &r.Object, &r.Size, &r.SHA256); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastGoodBackup returns the newest good upload of a target (ok false: none).
func LastGoodBackup(ctx context.Context, q querier, networkID, targetID string) (BackupRecord, bool, error) {
	var r BackupRecord
	err := q.QueryRowContext(ctx, `SELECT target_id, kind, result, reason, revision, last_index, checkpoint_index, time_ms,
		node_id, object, size, sha256 FROM backup_records WHERE network_id = ? AND target_id = ? AND kind = 'upload'
		AND result = 'ok' ORDER BY seq DESC LIMIT 1`, networkID, targetID).Scan(&r.TargetID, &r.Kind, &r.Result, &r.Reason,
		&r.Revision, &r.LastIndex, &r.Checkpoint, &r.TimeMs, &r.NodeID, &r.Object, &r.Size, &r.SHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, err == nil, err
}

// applyRequestBackup is the node command REQUEST_BACKUP (admin backup run): the node checked the session of the owner
// with a step-up; the state machine checks that the user is an active owner. The leader sends a backup to each target
// whose newest upload record is older than the request.
func applyRequestBackup(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RequestBackup{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RequestBackup")
	}
	if p.GetTimeMs() <= 0 {
		return reject("RequestBackup: no time")
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	if err := a.notAhead(p.GetTimeMs()); err != nil {
		return err
	}
	var state string
	if err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ? AND network_id = ?`, p.GetUserId(),
		net.id).Scan(&state); err != nil || state != "active" {
		return reject("RequestBackup: the user %s is not an active owner", p.GetUserId())
	}
	roles, err := userRoles(ctx, a, p.GetUserId())
	if err != nil {
		return err
	}
	if !roles["owner"] {
		return reject("RequestBackup: the user %s is not an active owner", p.GetUserId())
	}
	// S-150 (SR-2026-12-05b): at most one request in 10 minutes (else a node makes the leader upload again and again).
	last, err := BackupRunMs(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	if last > 0 && p.GetTimeMs() < last+backupRunGap {
		return reject("RequestBackup: at most one request in 10 minutes")
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET backup_run_ms = ? WHERE id = ?`, p.GetTimeMs(), net.id)
	return err
}

// BackupRunMs is the time of the newest REQUEST_BACKUP (0: none).
func BackupRunMs(ctx context.Context, q querier, networkID string) (int64, error) {
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT backup_run_ms FROM networks WHERE id = ?`, networkID).Scan(&ms)
	return ms, err
}

// LastBackupAttempt returns the time of the newest upload record of a target (0: none).
func LastBackupAttempt(ctx context.Context, q querier, networkID, targetID string) (int64, error) {
	var ms sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT max(time_ms) FROM backup_records WHERE network_id = ? AND target_id = ?
		AND kind = 'upload'`, networkID, targetID).Scan(&ms)
	return ms.Int64, err
}
