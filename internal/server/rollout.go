package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// The staged rollout on the nodes (plans/08 G7). The FSM starts it and selects the canaries; each node gives the
// held hosts their configuration from before the rollout; the leader ends the canary phase.

// rolloutWait is the canary phase at least; rolloutMax at most (canaries that do not report: the fleet continues
// when no canary reported a failure).
var (
	rolloutWait = 2 * time.Minute
	rolloutMax  = 10 * time.Minute
)

// heldSet is the configuration from before a rollout for its held hosts.
type heldSet struct {
	start uint64
	snap  *snapshot
	hosts map[string]bool
}

// rolloutState is the rollout of the state.
type rolloutState struct {
	start, revision uint64
	startedMs       int64
	canaries, held  []string
	state, reason   string
}

func (s *Server) rollout(ctx context.Context) (*rolloutState, error) {
	r := &rolloutState{}
	var canaries, held string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT start_index, revision, started_ms, canaries, held, state, reason FROM rollouts`).
		Scan(&r.start, &r.revision, &r.startedMs, &canaries, &held, &r.state, &r.reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.canaries, r.held = strings.Split(canaries, "\n"), strings.Split(held, "\n")
	return r, nil
}

// updateHeld keeps the configurations from before an active rollout (s.cacheMu is held). old is the cache before
// the new snapshot. A node that did not have them (for example, after a restart) gives the new configuration.
func (s *Server) updateHeld(ctx context.Context, old *snapshot) error {
	r, err := s.rollout(ctx)
	if err != nil {
		return err
	}
	if r == nil || r.state == "done" {
		s.held = nil
		return nil
	}
	if s.held != nil && s.held.start == r.start {
		return nil
	}
	if old == nil || old.index >= r.start {
		s.held = nil
		s.log.Warn("staged rollout: this node has no configuration from before the rollout; the held hosts get the new one",
			"rollout", r.start)
		return nil
	}
	hosts := map[string]bool{}
	for _, h := range r.held {
		hosts[h] = true
	}
	s.held = &heldSet{start: r.start, snap: old, hosts: hosts}
	return nil
}

// bundleFor returns the configuration of a host: during the canary phase (or a halted rollout), a held host gets
// its configuration from before the rollout, but never an older blocklist (a revocation is not held).
func (s *Server) bundleFor(snap *snapshot, id string) *apiv1.ConfigBundle {
	b := snap.bundles[id]
	s.cacheMu.Lock()
	h := s.held
	s.cacheMu.Unlock()
	if h == nil || b == nil || !h.hosts[id] {
		return b
	}
	old := h.snap.bundles[id]
	if old == nil || !slices.EqualFunc(old.GetBlocklist(), b.GetBlocklist(), bytes.Equal) {
		return b
	}
	return old
}

// canaryReport sends the health of a canary (ReportStatus) to the cluster.
func (s *Server) canaryReport(ctx context.Context, device string, version uint64, rollback bool, reason string) {
	r, err := s.rollout(ctx)
	if err != nil || r == nil || r.state != "canary" || !slices.Contains(r.canaries, device) {
		return
	}
	if !rollback && version < r.start {
		return // not the configuration of the rollout yet
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_CANARY_REPORT,
		&raftv1.CanaryReport{StartIndex: r.start, DeviceId: device, Ok: !rollback, Reason: clip(reason)})
	if err == nil {
		_, err = s.cfg.Raft.Apply(ctx, entry)
	}
	if err != nil {
		s.log.Warn("canary report", "device", device, "error", err)
	}
}

// AdvanceRollout ends the canary phase when it is time (the leader calls it): halted when a canary reported a
// failure; done after rolloutWait when all canaries reported success, or after rolloutMax without a failure.
func (s *Server) AdvanceRollout(ctx context.Context) error {
	r, err := s.rollout(ctx)
	if err != nil || r == nil || r.state != "canary" {
		return err
	}
	var ok, failed int
	var reason string
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT device_id, ok, reason FROM canary_reports WHERE start_index = ?`, r.start)
	if err != nil {
		return err
	}
	for rows.Next() {
		var dev, why string
		var good bool
		if err := rows.Scan(&dev, &good, &why); err != nil {
			rows.Close()
			return err
		}
		if good {
			ok++
		} else {
			failed++
			reason = fmt.Sprintf("canary %s went back to its last configuration: %s", dev, why)
		}
	}
	rows.Close()
	elapsed := s.cfg.Now().Sub(time.UnixMilli(r.startedMs))
	state := ""
	switch {
	case failed > 0:
		state = "halted"
	case elapsed >= rolloutWait && ok >= len(r.canaries):
		state, reason = "done", "all canaries are healthy"
	case elapsed >= rolloutMax:
		state, reason = "done", fmt.Sprintf("%d of %d canaries reported, no failure", ok, len(r.canaries))
	default:
		return nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_END_ROLLOUT,
		&raftv1.EndRollout{StartIndex: r.start, State: state, Reason: reason})
	if err != nil {
		return err
	}
	res, err := s.cfg.Raft.Apply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: end of the rollout rejected: %s", res.Reason)
	}
	if state == "halted" {
		s.log.Error("staged rollout halted: the held hosts keep their configuration", "revision", r.revision, "reason", reason)
		s.metrics.alerts.WithLabelValues("rollout_halted").Inc()
	} else {
		s.log.Info("staged rollout done", "revision", r.revision, "reason", reason)
	}
	return nil
}

// GetRollout returns the staged rollout (plans/08 G7).
func (a *adminService) GetRollout(ctx context.Context, _ *connect.Request[apiv1.GetRolloutRequest]) (*connect.Response[apiv1.GetRolloutResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	r, err := s.rollout(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetRolloutResponse{}
	if r == nil {
		return connect.NewResponse(resp), nil
	}
	resp.StartIndex, resp.Revision, resp.State, resp.Reason = r.start, r.revision, r.state, r.reason
	resp.StartedMs, resp.Held = r.startedMs, uint32(len(r.held))
	for _, c := range r.canaries {
		var name string
		_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, c).Scan(&name)
		var ok sql.NullBool
		var why string
		_ = s.cfg.State.QueryRowContext(ctx, `SELECT ok, reason FROM canary_reports WHERE start_index = ? AND device_id = ?`,
			r.start, c).Scan(&ok, &why)
		st := "waiting"
		if ok.Valid {
			st = map[bool]string{true: "healthy", false: "failed: " + why}[ok.Bool]
		}
		resp.Canaries = append(resp.Canaries, &apiv1.Canary{Name: name, State: st})
	}
	return connect.NewResponse(resp), nil
}
