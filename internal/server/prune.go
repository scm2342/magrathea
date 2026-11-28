package server

import (
	"context"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/manifest"
)

// PruneAudit submits the newest freshness statement of the voters (SetFreshness) as the time for the retention of
// the audit log (F22, F36 of the security review; fsm.applyPruneAudit). The leader calls it; a statement goes only
// once. It reports whether it submitted a statement.
func (s *Server) PruneAudit(ctx context.Context) (bool, error) {
	get := s.freshness.Load()
	if get == nil {
		return false, nil
	}
	stmt := (*get)()
	if stmt == nil {
		return false, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	at, err := freshness.Verify(stmt, manifest.Fingerprint(chain.Signed(0)[0]), chain.Current())
	if err != nil || at.UnixMilli() <= s.pruned.Load() {
		return false, nil // not for the current manifest yet, or sent already
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_PRUNE_AUDIT,
		&raftv1.PruneAudit{Freshness: stmt})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	s.pruned.Store(at.UnixMilli())
	if res.Rejected() {
		return false, fmt.Errorf("the retention of the audit log: %s", res.Reason)
	}
	return true, nil
}

// Checkpoint asks for a checkpoint of the state on each node (ADR-0046: the first backup of a network). It returns
// the index of the checkpoint.
func (s *Server) Checkpoint(ctx context.Context) (uint64, error) {
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_CHECKPOINT, &raftv1.Checkpoint{})
	if err != nil {
		return 0, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return 0, err
	}
	if res.Rejected() {
		return 0, fmt.Errorf("the checkpoint: %s", res.Reason)
	}
	return res.Index, nil
}
