package server

// Which devices are connected (release 0.19, plan 33): the node reports the devices that it sees. The node calls
// ReportPresence every PresenceInterval with the overlay addresses of the tunnels of its Nebula; the server adds the
// devices with an open long-poll.

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// PresenceInterval is the time between two reports of a node (question 206: a precision of 5 minutes).
const PresenceInterval = 5 * time.Minute

// presenceFresh: an observation in the replica that is newer than this is not sent again.
const presenceFresh = 4 * time.Minute

// ReportPresence sends the devices that this node sees: the devices of the overlay addresses of the tunnels, and the
// devices with an open long-poll. Only devices whose observation by this node in the replica is older than
// presenceFresh go into the batch. It returns the number of observations. Nothing when the view is off or the
// command is not enabled (an older node in the cluster).
func (s *Server) ReportPresence(ctx context.Context, tunnels []netip.Addr) (int, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/39/1"); err != nil || !on {
		return 0, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return 0, err
	}
	if on, err := fsm.PresenceOn(ctx, s.cfg.State, n.id); err != nil || !on {
		return 0, err
	}
	now := s.cfg.Now()
	seen := map[string]string{} // device -> way; a long-poll wins (the agent is there)
	for _, a := range tunnels {
		var id string
		err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE network_id = ? AND (ip4 = ? OR ip6 = ?)
			AND state <> 'revoked'`, n.id, a.Unmap().String(), a.String()).Scan(&id)
		if err == nil {
			seen[id] = "tunnel"
		}
	}
	for _, id := range s.polls.devices() {
		seen[id] = "api"
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	reportOn, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureReportRead) // plan 65 §3.4: the last report
	if err != nil {
		return 0, err
	}
	batch := &raftv1.ReportPresence{}
	sent := 0
	flush := func() error {
		if len(batch.GetSeen()) == 0 {
			return nil
		}
		if err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_PRESENCE, batch); err != nil {
			return err
		}
		sent += len(batch.GetSeen())
		batch = &raftv1.ReportPresence{}
		return nil
	}
	reports := s.lastReports()
	for _, id := range ids {
		var last, lastReport int64
		_ = s.cfg.State.QueryRowContext(ctx, `SELECT seen_ms, report_ms FROM device_presence WHERE device_id = ?
			AND node_id = ?`, id, s.cfg.NodeID).Scan(&last, &lastReport)
		var report int64
		if reportOn {
			report = reports[id]
		}
		if now.UnixMilli()-last < presenceFresh.Milliseconds() && report <= lastReport {
			continue
		}
		batch.Seen = append(batch.Seen, &raftv1.Presence{DeviceId: id, SeenMs: now.UnixMilli(), Via: seen[id],
			ReportMs: report})
		if len(batch.GetSeen()) == fsm.MaxPresenceBatch {
			if err := flush(); err != nil {
				return sent, err
			}
		}
	}
	err = flush()
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		s.log.Info("presence report rejected", "error", err) // for example, the view was turned off just now
		return sent, nil
	}
	return sent, err
}

// lastReports returns the time of the last report that this node took from each device since its start (S-515).
func (s *Server) lastReports() map[string]int64 {
	s.reports.mu.Lock()
	defer s.reports.mu.Unlock()
	out := map[string]int64{}
	for k, t := range s.reports.last {
		d, _, _ := strings.Cut(k, "|")
		out[d] = max(out[d], t.UnixMilli())
	}
	return out
}

// presenceOf returns the newest observation of the device by a node, and the names of the nodes that saw it in the
// last fsm.PresenceOnline (sorted).
func (s *Server) presenceOf(ctx context.Context, device string) (int64, []string, error) {
	var last sql.NullInt64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT max(seen_ms) FROM device_presence WHERE device_id = ?`, device).
		Scan(&last); err != nil {
		return 0, nil, err
	}
	via, err := column(ctx, s.cfg.State, `SELECT n.name FROM device_presence p JOIN nodes n ON n.id = p.node_id
		WHERE p.device_id = ? AND p.seen_ms > ? ORDER BY n.name`, device, s.cfg.Now().Add(-fsm.PresenceOnline).UnixMilli())
	return last.Int64, via, err
}
