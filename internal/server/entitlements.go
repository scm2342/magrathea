package server

// The signature round of the entitlements (ADR-0052, release 0.18): each voter signs the current entitlement of each
// device, again after half of its time or at a change of its content. The state machine checks each signature.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// replicaConfirmMax is the longest time after an own entry in which a voter signs from its replica (S-692): less than
// the time tolerance of the state machine, which is in the end of each reduction (plan 77 §4.2).
const replicaConfirmMax = 5 * time.Minute

// SignEntitlements signs the entitlements that need a new signature of this node (a voter of the current manifest)
// and submits them in batches. It returns the number of new signatures.
//
// S-692: a signature on an old content is valid from now on, and it stays in the Raft log also when the state machine
// refuses it. Thus a voter signs only when its replica has an own entry that is not older than replicaConfirmMax: then
// it has each change before this entry. raftnode.CheckFresh is not sufficient: a follower that gets a long log after a
// time off passes it with the entries that it has. When something needs a signature and there is no such entry, the
// node submits its version report again, and reads the contents after it. Without quorum the report fails, and the node
// signs nothing (it could not submit the signatures). A false leader can still answer for an entry that is not in the
// log (plan 39).
func (s *Server) SignEntitlements(ctx context.Context) (int, error) {
	n, old, err := s.signRound(ctx)
	if err != nil || !old {
		return n, err
	}
	at := s.cfg.Now()
	if _, err := s.reportVersion(ctx, nil, true); err != nil {
		return 0, fmt.Errorf("the confirmation of the replica before the signatures: %w", err)
	}
	s.replicaConfirmed.Store(at.UnixMilli())
	n, _, err = s.signRound(ctx)
	return n, err
}

// signRound is one round of SignEntitlements. old: something needs a signature, and the replica is not confirmed; the
// round signed nothing.
func (s *Server) signRound(ctx context.Context) (signed int, old bool, err error) {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, "cmd/38/1"); err != nil || !on {
		return 0, false, err // an older node in the cluster: it does not know the command
	}
	var manifests int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM manifests`).Scan(&manifests); err != nil || manifests == 0 {
		return 0, false, err // a new node before the snapshot
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return 0, false, err
	}
	var voteKey []byte
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == s.cfg.NodeID && n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			voteKey = manifest.VoteKey(n)
		}
	}
	if voteKey == nil || s.cfg.VoteSigner == nil {
		return 0, false, nil
	}
	vote := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: voteKey}
	// The devices, the server nodes with their Nebula key (from their version report), the valid profile tokens and
	// the IP pool leases (the enrollment without quorum, plan 30 step 3), and the publications of Kubernetes Services
	// (a new key of a proxy without quorum, plan 56 §5.5) and the clusters (the session of the operator, S-333), the
	// bridge identities (plan 58 §9), the service identities (plan 61 §5), and the workload classes with a
	// ServiceAccount (the enrollment of an instance, plan 73 §13).
	devices, err := column(ctx, s.cfg.State, `SELECT id FROM devices WHERE state IN ('active', 'pending', 'quarantined', 'lapsed')
		UNION ALL SELECT id FROM nodes WHERE state = 'active' AND nebula_pubkey IS NOT NULL
		UNION ALL SELECT id FROM tokens WHERE kind = 'profile' AND revoked_ms IS NULL AND expires_ms > ?
			AND host_number IS NULL AND proof_pubkey IS NOT NULL
		UNION ALL SELECT DISTINCT ? || node_id FROM ip_leases
		UNION ALL SELECT id FROM k8s_publications UNION ALL SELECT id FROM k8s_clusters
		UNION ALL SELECT id FROM wireguard_bridges WHERE deleted_ms IS NULL AND nebula_pubkey IS NOT NULL
		UNION ALL SELECT id FROM service_identities WHERE removed_ms IS NULL AND nebula_pubkey IS NOT NULL
		UNION ALL SELECT id FROM workload_classes WHERE k8s_cluster_id IS NOT NULL AND state = 'active' ORDER BY 1`, s.cfg.Now().UnixMilli(),
		statemodel.LeasePrefix)
	if err != nil {
		return 0, false, err
	}
	now := s.cfg.Now()
	since := now.Sub(time.UnixMilli(s.replicaConfirmed.Load()))
	confirmed, checked := since > -clockTolerance && since <= replicaConfirmMax, false
	batch := &raftv1.SignEntitlements{}
	flush := func() error {
		if len(batch.GetEntitlements())+len(batch.GetDeviceKeys()) == 0 {
			return nil
		}
		err := s.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS, batch)
		if err == nil {
			signed += len(batch.GetEntitlements()) + len(batch.GetDeviceKeys())
			s.replicaConfirmed.Store(now.UnixMilli()) // the replica has the entry, and now is before it
		}
		batch = &raftv1.SignEntitlements{}
		return err
	}
	// S-528: after a rotation of the node keys, the manifest has the new vote key before the signer of this node
	// changes to it. The state machine refuses signatures of the old key, and the refused batches stay in the Raft log:
	// skip the round until the signer has the key of the manifest. The check signs an entitlement of no subject. ready
	// reports whether the round can sign; it runs before the first content is signed.
	ready := func() (bool, error) {
		if checked {
			return true, nil
		}
		sig, err := sign.SignMessage(sign.PurposeEntitlement, &raftv1.Entitlement{VoterId: s.cfg.NodeID}, s.cfg.VoteSigner)
		if err != nil {
			return false, fmt.Errorf("server: the check of the vote key: %w", err)
		}
		if sign.VerifyAll(sign.PurposeEntitlement, sig, vote) != nil {
			s.log.Warn("entitlement signatures: the vote key of the signer is not the key of the manifest; skip the round")
			return false, nil
		}
		old = !confirmed
		checked = confirmed
		return confirmed, nil
	}
	for _, id := range devices {
		content, err := statemodel.Entitlement(ctx, s.cfg.State, id)
		if err != nil || content == nil {
			if err != nil {
				return signed, false, err
			}
			continue
		}
		validity, err := statemodel.EntitlementValidity(ctx, s.cfg.State, id)
		if err != nil {
			return signed, false, err
		}
		own, ownSigned, err := fsm.OwnEntitlementSigned(ctx, s.cfg.State, id, s.cfg.NodeID)
		if err != nil {
			return signed, false, err
		}
		// After a rotation of the node keys, the stored signature is of the old vote key: the signer of the current
		// manifest does not count it (found by the VM test k8s-services, plan 66 step h).
		if own != nil && statemodel.SameEntitlement(own, content) && sign.VerifyAll(sign.PurposeEntitlement, ownSigned, vote) == nil &&
			own.GetValidUntilMs()-now.UnixMilli() > statemodel.ResignBelow(validity).Milliseconds() {
			continue // valid for long enough (more than the staleness limit, with a margin)
		}
		if ok, err := ready(); err != nil || !ok {
			return signed, old, err
		}
		content.VoterId, content.TimeMs = s.cfg.NodeID, now.UnixMilli()
		content.ValidUntilMs = now.Add(statemodel.SignedValidity(validity)).UnixMilli()
		sig, err := sign.SignMessage(sign.PurposeEntitlement, content, s.cfg.VoteSigner)
		if err != nil {
			return signed, false, fmt.Errorf("server: the signature of an entitlement: %w", err)
		}
		batch.Entitlements = append(batch.Entitlements, sig)
		if len(batch.GetEntitlements()) == fsm.MaxEntitlementsBatch {
			if err := flush(); err != nil {
				return signed, false, err
			}
		}
	}
	// Plan 79 §4.11: the statements of the device keys of the devices in the scope of a gatekeeper, at a new key or
	// key epoch and before the end of the last statement (none before the gate gatekeeper/verdicts).
	keyDevices, err := statemodel.DeviceKeyDevices(ctx, s.cfg.State)
	if err != nil {
		return signed, false, err
	}
	for _, id := range keyDevices {
		content, err := statemodel.DeviceKey(ctx, s.cfg.State, id)
		if err != nil || content == nil {
			if err != nil {
				return signed, false, err
			}
			continue
		}
		validity, err := statemodel.EntitlementValidity(ctx, s.cfg.State, id)
		if err != nil {
			return signed, false, err
		}
		own, ownSigned, err := fsm.OwnDeviceKey(ctx, s.cfg.State, id, s.cfg.NodeID)
		if err != nil {
			return signed, false, err
		}
		if own != nil && statemodel.SameDeviceKey(content, own) && sign.VerifyAll(sign.PurposeDeviceKey, ownSigned, vote) == nil &&
			own.GetValidUntilMs()-now.UnixMilli() > statemodel.ResignBelow(validity).Milliseconds() {
			continue
		}
		if ok, err := ready(); err != nil || !ok {
			return signed, old, err
		}
		content.VoterId, content.TimeMs = s.cfg.NodeID, now.UnixMilli()
		content.ValidUntilMs = now.Add(statemodel.SignedValidity(validity)).UnixMilli()
		sig, err := sign.SignMessage(sign.PurposeDeviceKey, content, s.cfg.VoteSigner)
		if err != nil {
			return signed, false, fmt.Errorf("server: the statement of a device key: %w", err)
		}
		batch.DeviceKeys = append(batch.DeviceKeys, sig)
		if len(batch.GetDeviceKeys()) == fsm.MaxEntitlementsBatch {
			if err := flush(); err != nil {
				return signed, false, err
			}
		}
	}
	err = flush()
	return signed, false, err
}

// entitlementWait is the longest wait of a certificate request for the signatures of the voters (a new device, a
// change of its groups): then the request fails as unavailable, and the agent tries again.
const entitlementWait = 15 * time.Second

// RunEntitlements runs the signature round soon after each change of the state (at most each 2 s, and each minute),
// so that a new device waits only some seconds for its entitlement. It returns when ctx ends.
func (s *Server) RunEntitlements(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		changed := s.cfg.Raft.Changed()
		if _, err := s.SignEntitlements(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("entitlement signatures", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-ticker.C:
		}
		select { // more changes come together
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// proof is the input of the guard of the signer (ADR-0052) for a certificate of the subject: the manifest chain, and
// the signatures of the voters on its entitlement. When the manifest requires the entitlements, it waits up to
// entitlementWait for a majority.
func (s *Server) proof(ctx context.Context, kind, subject string) (*pki.Proof, error) {
	if kind == "bootstrap" || kind == "operational" {
		if p, err := s.queuedProof(ctx, kind, subject); err != nil || p != nil {
			return p, err
		}
	}
	for deadline := s.cfg.Now().Add(entitlementWait); ; {
		changed := s.cfg.Raft.Changed()
		chain, err := s.currentChain(ctx)
		if err != nil {
			return nil, err
		}
		p := &pki.Proof{Kind: kind, SubjectID: subject, Manifests: chain.Signed(0)}
		keys := map[string][]byte{} // the vote keys of the voters of the current manifest
		for _, n := range chain.Current().GetNodes() {
			if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
				keys[n.GetId()] = manifest.VoteKey(n)
			}
		}
		voters := len(keys)
		_, stored, err := fsm.EntitlementSignatures(ctx, s.cfg.State, subject, s.cfg.Now())
		if err != nil {
			return nil, err
		}
		// S-528: only the signatures of the current vote keys count, as in the guard of the signer. A signature of
		// an old vote key (after a rotation of the node keys, before the next round) makes the request wait.
		sigs := slices.DeleteFunc(stored, func(sg *signv1.Signed) bool { return !currentVote(sg, keys) })
		p.Entitlements = sigs
		if !s.cfg.Guarded || !chain.Current().GetEntitlementsRequired() || len(sigs) >= sign.Majority(voters) {
			return p, nil
		}
		if !s.cfg.Now().Before(deadline) {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("the entitlement of the device waits for the "+
				"signatures of the voters (ADR-0052): try again"))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		case <-time.After(time.Second):
		}
	}
}

// currentVote reports whether the signature on an entitlement is of the vote key of its voter in the current manifest.
func currentVote(sg *signv1.Signed, keys map[string][]byte) bool {
	e := &raftv1.Entitlement{}
	if proto.Unmarshal(sg.GetBody(), e) != nil || keys[e.GetVoterId()] == nil {
		return false
	}
	return sign.VerifyAll(sign.PurposeEntitlement, sg, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: keys[e.GetVoterId()]}) == nil
}

// queuedProof is the proof of a device of the local queue (the enrollment without quorum, plan 30 step 3): its
// EnrollDevice, and the signatures on its token and on the lease of this node; no wait (there is no quorum). nil:
// the device is not in the queue.
func (s *Server) queuedProof(ctx context.Context, kind, subject string) (*pki.Proof, error) {
	qs, err := s.queued(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(qs, func(q queuedEnroll) bool { return q.p.GetDeviceId() == subject })
	if i < 0 {
		return nil, nil
	}
	q := qs[i].p
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	p := &pki.Proof{Kind: kind, SubjectID: subject, Manifests: chain.Signed(0), Queued: q}
	if qs[i].oidc { // question 210: no token; a node without the signer guard only (enrollQueuedOidc)
		return p, nil
	}
	var tokenID string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM tokens WHERE hash = ?`, q.GetTokenHash()).Scan(&tokenID); err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	if _, p.TokenEntitlements, err = fsm.EntitlementSignatures(ctx, s.cfg.State, tokenID, now); err != nil {
		return nil, err
	}
	if _, p.LeaseEntitlements, err = fsm.EntitlementSignatures(ctx, s.cfg.State, statemodel.LeasePrefix+s.cfg.NodeID, now); err != nil {
		return nil, err
	}
	return p, nil
}
