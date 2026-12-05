package server

// The automatic backups (release 0.37, plan 44, ADR-0074): the steps of the leader.

import (
	"context"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
)

// BackupStep submits BACKUP_STEP with a new freshness statement of the voters when a change waits whose waiting time
// ends before the statement (plan 44 §3.3). The leader calls it about each hour. It reports whether it submitted one.
func (s *Server) BackupStep(ctx context.Context) (bool, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/55/1"); err != nil || !on {
		return false, err
	}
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
	if err != nil {
		return false, nil
	}
	var due int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM pending_activations p JOIN networks n
		ON n.id = p.network_id WHERE p.until_ms <= ? AND n.backup_step_ms < ?`, at.UnixMilli(), at.UnixMilli()).Scan(&due); err != nil {
		return false, err
	}
	if due == 0 {
		return false, nil
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_BACKUP_STEP,
		&raftv1.BackupStep{Freshness: stmt})
	if err != nil {
		return false, err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return false, err
	}
	if res.Rejected() {
		return false, fmt.Errorf("the step of the backup targets: %s", res.Reason)
	}
	return true, nil
}
