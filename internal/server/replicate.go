package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
)

const (
	// logBatchWait: after a new entry in a local log, the replicator waits this long, so that one batch has more
	// entries.
	logBatchWait = 2 * time.Second
	// logInterval: the replicator also tries at this interval (for example, after a failure).
	logInterval = time.Minute
	// logKeep: replicated entries stay in the local logs this long (diagnostics), then the node deletes them.
	logKeep = 7 * 24 * time.Hour
)

// localLog is a node-local log that the node sends to the cluster in batched, node-signed commands (plans/07): the
// issue log (RecordIssuedCerts) and the audit log (RecordAuditEvents).
type localLog struct {
	name    string
	table   string // local table; replicated_ms marks the replicated rows
	key     string // primary key column
	order   string // column for the order of the batches
	batch   int
	command raftv1.CommandType
	item    func() proto.Message
	message func([]proto.Message) proto.Message
	counter *prometheus.CounterVec // result
}

func (s *Server) issueLog() *localLog {
	return &localLog{name: "issue log", table: "local_issued_certs", key: "fingerprint", order: "created_ms",
		batch: fsm.MaxIssuedCertsBatch, command: raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS,
		item: func() proto.Message { return &raftv1.IssuedCert{} },
		message: func(m []proto.Message) proto.Message {
			p := &raftv1.RecordIssuedCerts{}
			for _, c := range m {
				p.Certs = append(p.Certs, c.(*raftv1.IssuedCert))
			}
			return p
		},
		counter: s.metrics.issueLog}
}

func (s *Server) auditLog() *localLog {
	return &localLog{name: "audit log", table: "local_audit_events", key: "id", order: "time_ms",
		batch: fsm.MaxAuditEventsBatch, command: raftv1.CommandType_COMMAND_TYPE_RECORD_AUDIT_EVENTS,
		item: func() proto.Message { return &raftv1.AuditEvent{} },
		message: func(m []proto.Message) proto.Message {
			p := &raftv1.RecordAuditEvents{}
			for _, e := range m {
				p.Events = append(p.Events, e.(*raftv1.AuditEvent))
			}
			return p
		},
		counter: s.metrics.auditLog}
}

// postureLog is the last posture report of each device (plans/24, question 109).
func (s *Server) postureLog() *localLog {
	return &localLog{name: "posture reports", table: "local_postures", key: "device_id", order: "reported_ms",
		batch: fsm.MaxPosturesBatch, command: raftv1.CommandType_COMMAND_TYPE_RECORD_POSTURES,
		item: func() proto.Message { return &raftv1.DevicePosture{} },
		message: func(m []proto.Message) proto.Message {
			p := &raftv1.RecordPostures{}
			for _, d := range m {
				p.Postures = append(p.Postures, d.(*raftv1.DevicePosture))
			}
			return p
		},
		counter: s.metrics.postureLog}
}

// kickLogs tells the replicator that a local log has a new entry.
func (s *Server) kickLogs() {
	select {
	case s.logKick <- struct{}{}:
	default:
	}
}

// ReplicateLogs sends the local issue log and the local audit log to the cluster in batches (plans/02, plans/07)
// until ctx ends. Without quorum, the entries stay in the local logs, and the node tries again later.
func (s *Server) ReplicateLogs(ctx context.Context) {
	ticker := time.NewTicker(logInterval)
	defer ticker.Stop()
	for {
		// The queued enrollments first: the issue logs of their devices need them in the state (question 100).
		done, err := s.replayQueue(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("local queue replay", "error", err)
		}
		if _, err := s.replayRevocations(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("local revocation replay", "error", err)
		}
		for _, l := range []*localLog{s.issueLog(), s.auditLog(), s.postureLog()} {
			if !done && l.command == raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS {
				continue
			}
			if _, err := s.replicate(ctx, l); err != nil && ctx.Err() == nil {
				s.log.Warn(l.name+" replication", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.logKick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(logBatchWait):
			}
		}
	}
}

// ReplicateIssueLogOnce sends all unreplicated entries of the issue log and returns their number.
func (s *Server) ReplicateIssueLogOnce(ctx context.Context) (int, error) {
	return s.replicate(ctx, s.issueLog())
}

// ReplicateAuditLogOnce sends all unreplicated entries of the audit log and returns their number.
func (s *Server) ReplicateAuditLogOnce(ctx context.Context) (int, error) {
	return s.replicate(ctx, s.auditLog())
}

// replicate sends all unreplicated entries of l and returns their number. If the FSM rejects a batch, the node
// sends the entries one at a time; a rejected entry is marked as done with an error in the log, so that it does
// not stop the replication of the others.
func (s *Server) replicate(ctx context.Context, l *localLog) (int, error) {
	total := 0
	for {
		keys, items, err := s.unreplicated(ctx, l)
		if err != nil || len(items) == 0 {
			return total, err
		}
		rejected, err := s.applyLog(ctx, l, items)
		if err != nil {
			return total, err
		}
		if rejected != "" {
			s.log.Warn(l.name+" batch rejected; sending the entries one at a time", "reason", rejected)
			for i := range items {
				reason, err := s.applyLog(ctx, l, items[i:i+1])
				if err != nil {
					return total, err
				}
				if reason != "" {
					s.log.Error(l.name+" entry rejected", l.key, keyString(keys[i]), "reason", reason)
					l.counter.WithLabelValues("rejected").Inc()
				} else {
					l.counter.WithLabelValues("ok").Inc()
				}
				if err := s.markReplicated(ctx, l, keys[i:i+1]); err != nil {
					return total, err
				}
			}
		} else {
			l.counter.WithLabelValues("ok").Add(float64(len(items)))
			if err := s.markReplicated(ctx, l, keys); err != nil {
				return total, err
			}
		}
		total += len(items)
		if len(items) < l.batch {
			break
		}
	}
	_, err := s.cfg.Local.ExecContext(ctx, `DELETE FROM `+l.table+` WHERE replicated_ms < ?`,
		s.cfg.Now().Add(-logKeep).UnixMilli())
	return total, err
}

func keyString(k any) string {
	if b, ok := k.([]byte); ok {
		return fmt.Sprintf("%x", b)
	}
	return fmt.Sprint(k)
}

func (s *Server) unreplicated(ctx context.Context, l *localLog) ([]any, []proto.Message, error) {
	rows, err := s.cfg.Local.QueryContext(ctx, `SELECT `+l.key+`, payload FROM `+l.table+`
		WHERE replicated_ms IS NULL ORDER BY `+l.order+` LIMIT ?`, l.batch)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var keys []any
	var items []proto.Message
	for rows.Next() {
		var key any
		var payload []byte
		if err := rows.Scan(&key, &payload); err != nil {
			return nil, nil, err
		}
		it := l.item()
		if err := proto.Unmarshal(payload, it); err != nil {
			return nil, nil, fmt.Errorf("local %s %s: %w", l.name, keyString(key), err)
		}
		keys, items = append(keys, key), append(items, it)
	}
	return keys, items, rows.Err()
}

// applyLog applies one batch command. It returns the reason of a rejection, or an error when the cluster can not
// accept the command.
func (s *Server) applyLog(ctx context.Context, l *localLog, items []proto.Message) (string, error) {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, l.command, l.message(items))
	if err != nil {
		return "", err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return "", err
	}
	return res.Reason, nil
}

func (s *Server) markReplicated(ctx context.Context, l *localLog, keys []any) error {
	if len(keys) == 0 {
		return nil
	}
	args := append([]any{s.cfg.Now().UnixMilli()}, keys...)
	_, err := s.cfg.Local.ExecContext(ctx, `UPDATE `+l.table+` SET replicated_ms = ? WHERE `+l.key+` IN (?`+
		strings.Repeat(", ?", len(keys)-1)+`)`, args...)
	return err
}
