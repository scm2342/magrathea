package server

import (
	"context"
	"sync"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// identityLimitState is the memory of IdentityLimitStep: the identities of the caller that waited for the limit at the
// last step of this node as the leader (nil: not the leader at the last step).
type identityLimitState struct {
	mu      sync.Mutex
	waiting map[string]bool
}

// IdentityLimitStep is the step of the webhook event alert.identity_limit (ADR-0104 item 9; servernode, each round):
// the leader compares the identities of the caller that wait for the limit in the current snapshot of the
// configuration with those of its last step, and records the alert for each new one. A new leader has no last step:
// it records the alert for each identity that waits (a repeated event is better than a lost one). RecordAlert sends
// one kind and object at most once an hour. Only after the gate of the kind (all server nodes know it). Then the
// leader starts an identity epoch when a list of the mode certificate is over the limit (identityEpochStep).
func (s *Server) IdentityLimitStep(ctx context.Context, leader bool) error {
	st := &s.identityLimit
	if !leader {
		st.mu.Lock()
		st.waiting = nil
		st.mu.Unlock()
		return nil
	}
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes060); err != nil || !on {
		return err
	}
	snap, err := s.config(ctx)
	if err != nil {
		return err
	}
	now := map[string]bool{}
	for _, id := range snap.identities() {
		if id.state == identityWaits && id.waits == waitsLimit {
			now[id.id] = true
		}
	}
	st.mu.Lock()
	prev := st.waiting
	st.waiting = now
	st.mu.Unlock()
	for _, id := range snap.identities() { // sorted: the same order on each step
		if now[id.id] && !prev[id.id] {
			s.RecordAlert(ctx, fsm.EventIdentityLimit, id.id)
		}
	}
	return s.identityEpochStep(ctx, snap)
}

// identityEpochStep is the step of the leader for the identity epoch (plan 77 §4.4, ADR-0104 item 5, questions 652,
// 661): for each identity of the caller that waits for the limit in the mode certificate (sorted), it takes the groups
// of its list in their order (the most reductions first, then the name), and submits START_IDENTITY_EPOCH for the first
// group that the state machine accepts (the same check on the replica of the leader). At most one epoch in each round:
// the next round sees the new configuration. The state machine checks the condition again with its state, so a false
// leader can not start an epoch outside it.
func (s *Server) identityEpochStep(ctx context.Context, snap *snapshot) error {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureIdentityCert); err != nil || !on {
		return err
	}
	nw, err := s.network(ctx)
	if err != nil {
		return err
	}
	t, err := fsm.StateTime(ctx, s.cfg.State)
	if err != nil {
		return err
	}
	tried := map[string]bool{}
	for _, id := range snap.identities() {
		if id.state != identityWaits || id.waits != waitsLimit {
			continue
		}
		for _, g := range id.epochGroups {
			if tried[g] {
				continue
			}
			tried[g] = true
			why, err := fsm.IdentityEpochRefusal(ctx, s.cfg.State, nw.id, g, t)
			if err != nil {
				return err
			}
			if why != "" {
				continue
			}
			entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_START_IDENTITY_EPOCH,
				&raftv1.StartIdentityEpoch{Group: g, TimeMs: s.cfg.Now().UnixMilli()})
			if err != nil {
				return err
			}
			res, err := s.raftApply(ctx, entry)
			if err != nil {
				return err
			}
			if res.Rejected() {
				s.log.Warn("the identity epoch", "group", g, "reason", res.Reason)
				continue
			}
			s.metrics.epoch(g)
			s.log.Info("an identity epoch started", "group", g, "identity", id.kind+"/"+id.id)
			return nil
		}
	}
	return nil
}
