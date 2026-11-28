package server

import (
	"context"

	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/auditexport"
)

// ExportAudit sends the next events of this node to the sinks (F22, F36 of the security review): only the events
// in the hash chain, with their number and hash; the cursor of each sink is in the local database.
func (s *Server) ExportAudit(ctx context.Context, sinks []auditexport.Sink) {
	x := &auditexport.Exporter{Local: s.cfg.Local, Events: s.ownAuditEvents, Log: s.log,
		Sent: func(sink string, n int, ok bool) {
			if ok {
				s.metrics.exported.WithLabelValues("ok", sink).Add(float64(n))
			} else {
				s.metrics.exported.WithLabelValues("error", sink).Inc()
			}
		}}
	x.Round(ctx, sinks)
}

// ownAuditEvents returns up to limit events of this node in the chain after the number after.
func (s *Server) ownAuditEvents(ctx context.Context, after uint64, limit int) ([]auditchain.Linked, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, time_ms, node_id, actor, action, target, details, seq,
		prev_hash, hash FROM audit_events WHERE node_id = ? AND seq > ? ORDER BY seq LIMIT ?`, s.cfg.NodeID, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auditchain.Linked
	for rows.Next() {
		var l auditchain.Linked
		if err := rows.Scan(&l.ID, &l.TimeMs, &l.NodeID, &l.Actor, &l.Action, &l.Target, &l.Details, &l.Seq, &l.Prev,
			&l.Hash); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
