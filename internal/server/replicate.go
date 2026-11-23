package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"google.golang.org/protobuf/proto"
)

const (
	// issueLogBatchWait: after a new certificate, the replicator waits this long, so that one batch has more
	// certificates.
	issueLogBatchWait = 2 * time.Second
	// issueLogInterval: the replicator also tries at this interval (for example, after a failure).
	issueLogInterval = time.Minute
	// issueLogKeep: replicated entries stay in the local log this long (diagnostics), then the node deletes them.
	issueLogKeep = 7 * 24 * time.Hour
)

// kickIssueLog tells the replicator that the local issue log has a new entry.
func (s *Server) kickIssueLog() {
	select {
	case s.issueKick <- struct{}{}:
	default:
	}
}

// ReplicateIssueLog sends the local issue log to the cluster in batches (RecordIssuedCerts, plans/02) until ctx
// ends. Without quorum, the entries stay in the local log, and the node tries again later.
func (s *Server) ReplicateIssueLog(ctx context.Context) {
	ticker := time.NewTicker(issueLogInterval)
	defer ticker.Stop()
	for {
		if _, err := s.ReplicateIssueLogOnce(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("issue log replication", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.issueKick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(issueLogBatchWait):
			}
		}
	}
}

// ReplicateIssueLogOnce sends all unreplicated entries and returns their number. If the FSM rejects a batch, the
// node sends the entries one at a time; a rejected entry is marked as done with an error in the log, so that it
// does not stop the replication of the others.
func (s *Server) ReplicateIssueLogOnce(ctx context.Context) (int, error) {
	total := 0
	for {
		fps, certs, err := s.unreplicated(ctx)
		if err != nil || len(certs) == 0 {
			return total, err
		}
		rejected, err := s.applyIssued(ctx, certs)
		if err != nil {
			return total, err
		}
		if rejected != "" {
			s.log.Warn("issue log batch rejected; sending the entries one at a time", "reason", rejected)
			for i, c := range certs {
				reason, err := s.applyIssued(ctx, []*raftv1.IssuedCert{c})
				if err != nil {
					return total, err
				}
				if reason != "" {
					s.log.Error("issue log entry rejected", "fingerprint", fmt.Sprintf("%x", fps[i]), "reason", reason)
					s.metrics.issueLog.WithLabelValues("rejected").Inc()
				} else {
					s.metrics.issueLog.WithLabelValues("ok").Inc()
				}
				if err := s.markReplicated(ctx, fps[i:i+1]); err != nil {
					return total, err
				}
			}
		} else {
			s.metrics.issueLog.WithLabelValues("ok").Add(float64(len(certs)))
			if err := s.markReplicated(ctx, fps); err != nil {
				return total, err
			}
		}
		total += len(certs)
		if len(certs) < fsm.MaxIssuedCertsBatch {
			break
		}
	}
	_, err := s.cfg.Local.ExecContext(ctx, `DELETE FROM local_issued_certs WHERE replicated_ms < ?`,
		s.cfg.Now().Add(-issueLogKeep).UnixMilli())
	return total, err
}

func (s *Server) unreplicated(ctx context.Context) ([][]byte, []*raftv1.IssuedCert, error) {
	rows, err := s.cfg.Local.QueryContext(ctx, `SELECT fingerprint, payload FROM local_issued_certs
		WHERE replicated_ms IS NULL ORDER BY created_ms LIMIT ?`, fsm.MaxIssuedCertsBatch)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var fps [][]byte
	var certs []*raftv1.IssuedCert
	for rows.Next() {
		var fp, payload []byte
		if err := rows.Scan(&fp, &payload); err != nil {
			return nil, nil, err
		}
		c := &raftv1.IssuedCert{}
		if err := proto.Unmarshal(payload, c); err != nil {
			return nil, nil, fmt.Errorf("local issue log %x: %w", fp, err)
		}
		fps, certs = append(fps, fp), append(certs, c)
	}
	return fps, certs, rows.Err()
}

// applyIssued applies one RecordIssuedCerts. It returns the reason of a rejection, or an error when the cluster
// can not accept the command.
func (s *Server) applyIssued(ctx context.Context, certs []*raftv1.IssuedCert) (string, error) {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS,
		&raftv1.RecordIssuedCerts{Certs: certs})
	if err != nil {
		return "", err
	}
	res, err := s.cfg.Raft.Apply(ctx, entry)
	if err != nil {
		return "", err
	}
	return res.Reason, nil
}

func (s *Server) markReplicated(ctx context.Context, fps [][]byte) error {
	if len(fps) == 0 {
		return nil
	}
	args := []any{s.cfg.Now().UnixMilli()}
	for _, fp := range fps {
		args = append(args, fp)
	}
	_, err := s.cfg.Local.ExecContext(ctx, `UPDATE local_issued_certs SET replicated_ms = ? WHERE fingerprint IN (?`+
		strings.Repeat(", ?", len(fps)-1)+`)`, args...)
	return err
}
