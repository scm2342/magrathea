package server

import (
	"context"
	"sync"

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
// one kind and object at most once an hour. Only after the gate of the kind (all server nodes know it).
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
	return nil
}
