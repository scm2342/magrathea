package server

// The signature round of the entitlements (ADR-0052, release 0.18): each voter signs the current entitlement of each
// device, again after half of its time or at a change of its content. The state machine checks each signature.

import (
	"context"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// SignEntitlements signs the entitlements that need a new signature of this node (a voter of the current manifest)
// and submits them in batches. It returns the number of new signatures.
func (s *Server) SignEntitlements(ctx context.Context) (int, error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/38/1"); err != nil || !on {
		return 0, err // an older node in the cluster: it does not know the command
	}
	var manifests int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM manifests`).Scan(&manifests); err != nil || manifests == 0 {
		return 0, err // a new node before the snapshot
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return 0, err
	}
	voter := false
	for _, n := range chain.Current().GetNodes() {
		voter = voter || (n.GetId() == s.cfg.NodeID && n.GetRole() == signv1.ManifestNode_ROLE_VOTER)
	}
	if !voter || s.cfg.VoteSigner == nil {
		return 0, nil
	}
	devices, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE state IN ('active', 'pending', 'quarantined')
		ORDER BY id`)
	if err != nil {
		return 0, err
	}
	now := s.cfg.Now()
	signed := 0
	batch := &raftv1.SignEntitlements{}
	flush := func() error {
		if len(batch.GetEntitlements()) == 0 {
			return nil
		}
		err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS, batch)
		if err == nil {
			signed += len(batch.GetEntitlements())
		}
		batch = &raftv1.SignEntitlements{}
		return err
	}
	for _, id := range devices {
		content, err := statemodel.Entitlement(ctx, s.cfg.State, id)
		if err != nil || content == nil {
			if err != nil {
				return signed, err
			}
			continue
		}
		validity, err := statemodel.EntitlementValidity(ctx, s.cfg.State, id)
		if err != nil {
			return signed, err
		}
		own, err := fsm.OwnEntitlement(ctx, s.cfg.State, id, s.cfg.NodeID)
		if err != nil {
			return signed, err
		}
		if own != nil && statemodel.SameEntitlement(own, content) && own.GetValidUntilMs()-now.UnixMilli() > validity.Milliseconds()/2 {
			continue // valid for more than half of its time
		}
		content.VoterId, content.TimeMs, content.ValidUntilMs = s.cfg.NodeID, now.UnixMilli(), now.Add(validity).UnixMilli()
		sig, err := sign.SignMessage(sign.PurposeEntitlement, content, s.cfg.VoteSigner)
		if err != nil {
			return signed, fmt.Errorf("server: the signature of an entitlement: %w", err)
		}
		batch.Entitlements = append(batch.Entitlements, sig)
		if len(batch.GetEntitlements()) == fsm.MaxEntitlementsBatch {
			if err := flush(); err != nil {
				return signed, err
			}
		}
	}
	return signed, flush()
}
