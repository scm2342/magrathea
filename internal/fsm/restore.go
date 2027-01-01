package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// restoreRequest returns the request of the new node of a restore (RecoverCluster version 2) after the check of its
// signature (the proof of the node key); nil for another entry.
func restoreRequest(env *raftv1.Envelope) (*signv1.NodeJoinRequest, *raftv1.RecoverCluster, error) {
	if env.GetType() != raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER || env.GetVersion() != 2 {
		return nil, nil, nil
	}
	p := &raftv1.RecoverCluster{}
	if err := proto.Unmarshal(env.GetPayload(), p); err != nil {
		return nil, nil, reject("malformed RecoverCluster")
	}
	req := &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(p.GetJoinRequest().GetBody(), req); err != nil || len(req.GetApiPubkey()) != 32 {
		return nil, nil, reject("RecoverCluster: malformed request of the new node")
	}
	key := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: req.GetApiPubkey()}
	if err := sign.VerifyAll(sign.PurposeNodeJoin, p.GetJoinRequest(), key); err != nil {
		return nil, nil, reject("RecoverCluster: the request of the new node: %v", err)
	}
	if req.GetNodeId() != env.GetSigner() {
		return nil, nil, reject("RecoverCluster: the signer is not the new node")
	}
	if err := sign.VerifyAll(sign.PurposeRaftCommand, &signv1.Signed{Body: env.GetPayload(),
		Signatures: env.GetSignatures()}, key); err != nil {
		return nil, nil, reject("RecoverCluster: signature: %v", err)
	}
	return req, p, nil
}

// applyRestoreCluster is RecoverCluster version 2, the restore from a backup (ADR-0046, ADR-0050): a new node,
// which the state does not have yet, becomes the only voter with the next manifest signed by the offline root; the
// old nodes become non-voters. The credentials go (the credential key was on the lost nodes): the new node is the
// only credential node, the local users are invited, and an owner gets a new invitation.
func applyRestoreCluster(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	req, p, err := restoreRequest(a.env)
	if err != nil {
		return err
	}
	if exists, err := (&changeSet{apply: a}).exists(ctx, `SELECT 1 FROM nodes WHERE id = ?`, req.GetNodeId()); err != nil {
		return err
	} else if exists {
		return reject("RecoverCluster: node %s is in the state already", req.GetNodeId())
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	prev := chain.Current()
	if len(prev.GetRootPubkey()) == 0 {
		return reject("a restore needs the offline root (ADR-0046)")
	}
	next, err := chain.CheckNext(p.GetManifest())
	if err != nil {
		return reject("the manifest: %v", err)
	}
	taken, err := NodeNames(ctx, a.tx)
	if err != nil {
		return err
	}
	want := RestoreManifest(prev, req, taken)
	roles, err := credentialRolesGate(ctx, a)
	if err != nil {
		return err
	}
	if !sameContent(next, want, roles) {
		return reject("the manifest is not the current manifest with the new node as the only voter")
	}
	if err := chain.Append(p.GetManifest()); err != nil {
		return reject("the manifest: %v", err)
	}
	now := a.env.GetSubmittedMs()
	ca, caFP, err := parseNodeCA(req.GetCaCertificate(), now)
	if err != nil {
		return err
	}
	// The owner invitation (as InitNetwork).
	tok := p.GetOwnerInvitation()
	var role string
	err = a.tx.QueryRowContext(ctx, `SELECT role FROM user_roles WHERE user_id = ? AND role = 'owner'`, tok.GetUserId()).Scan(&role)
	switch {
	case err != nil:
		return reject("RecoverCluster: the invitation is not for an owner")
	case !ids.Valid(ids.Token, tok.GetId()) || len(tok.GetHash()) != 32 || tok.GetKind() != "user" ||
		tok.GetMaxUses() != 1 || !approvalModes[tok.GetApprovalMode()] || tok.GetExpiresMs() <= now:
		return reject("RecoverCluster: the owner invitation must be a single-use user token that is valid")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetManifest())
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(p.GetManifest().GetBody())
	for _, s := range []stmt{
		{`INSERT INTO manifests VALUES (?, ?, ?, ?)`, []any{net.id, next.GetVersion(), raw, bodyHash[:]}},
		{`UPDATE nodes SET role = 'nonvoter', credentials = 0 WHERE network_id = ? AND state = 'active'`, []any{net.id}},
		// The lost node with the name of the new node (RestoreManifest).
		{`UPDATE nodes SET name = ? WHERE network_id = ? AND name = ?`, []any{lostName(taken, req.GetName()), net.id,
			req.GetName()}},
		{`DELETE FROM voter_recommendations WHERE network_id = ?`, []any{net.id}},
		// ADR-0050: the credentials of the lost credential key go; the users set them again.
		{`DELETE FROM credentials`, nil},
		{`DELETE FROM credential_key_shares`, nil},
		{`UPDATE networks SET credential_rotation_due = 0, credential_pubkey = NULL WHERE id = ?`, []any{net.id}},
		{`UPDATE users SET state = 'invited' WHERE network_id = ? AND kind = 'local' AND state = 'active'`, []any{net.id}},
		{`INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode, max_uses, uses, expires_ms, created_by, created_ms, revoked_ms, proof_pubkey) VALUES (?, ?, ?, 'user', ?, NULL, ?, 1, 0, ?, ?, ?, NULL, NULL)`,
			[]any{tok.GetId(), net.id, tok.GetHash(), tok.GetUserId(), tok.GetApprovalMode(), tok.GetExpiresMs(),
				req.GetNodeId(), now}},
	} {
		if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	// S-101 (SR-2026-12-04): the other values sealed to the lost credential key can not open again (as S-74 for the
	// rotation): the client secrets of the IdPs and the webhook are set again by an admin, a refresh token needs a
	// new login.
	if fix, err := fixes034(ctx, a); err != nil {
		return err
	} else if fix {
		for _, s := range []stmt{
			{`UPDATE idp_clients SET secret = NULL WHERE idp_id IN (SELECT id FROM idps WHERE network_id = ?)`, []any{net.id}},
			{`UPDATE idp_proofs SET refresh_token = NULL WHERE user_id IN (SELECT id FROM users WHERE network_id = ?)`,
				[]any{net.id}},
			{`DELETE FROM webhook_events WHERE network_id = ? AND state = 'waiting'`, []any{net.id}},
			{`DELETE FROM webhooks WHERE network_id = ?`, []any{net.id}},
		} {
			if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
				return err
			}
		}
	}
	// Plan 44 §3.1: the secrets of the backup targets, as S-101 (a network without the gate has no targets).
	if err := clearBackupSecrets(ctx, a, net.id); err != nil {
		return err
	}
	if err := insertNode(ctx, a, net, req, "voter", 1, caFP, ca.NotAfter().UnixMilli(), now); err != nil {
		return err
	}
	// Plan 77 §4.5: the signatures and the changes after the backup are lost: a new warm-up.
	return restartIdentityCert(ctx, a)
}

// restoreSealKey returns the key of the seal of a restore entry (the node is not in the state yet), or nil.
func restoreSealKey(env *raftv1.Envelope) ([]byte, error) {
	req, _, err := restoreRequest(env)
	if err != nil || req == nil {
		return nil, err
	}
	if env.GetSubmitter() != req.GetNodeId() {
		return nil, errors.New("the submitter is not the new node")
	}
	return bytes.Clone(req.GetApiPubkey()), nil
}

// RestoreManifest returns the manifest of a restore (ADR-0046): the nodes of prev as non-voters, and the new node of
// req as the only voter. A lost node with the name of the new node gets the name of lostName (an admin gives the
// new node the name of the lost one). taken are the names of the nodes of the state (NodeNames).
func RestoreManifest(prev *signv1.Manifest, req *signv1.NodeJoinRequest, taken map[string]bool) *signv1.Manifest {
	next := proto.Clone(prev).(*signv1.Manifest)
	lost := lostName(taken, req.GetName())
	for _, n := range next.GetNodes() {
		n.Role = signv1.ManifestNode_ROLE_NONVOTER
		n.Credential = false // S-10: the new node is the only credential node (applyRestoreCluster)
		if n.GetName() == req.GetName() {
			n.Name = lost
		}
	}
	next.Nodes = append(next.Nodes, &signv1.ManifestNode{Id: req.GetNodeId(), Name: req.GetName(),
		Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(),
		CaCertificate: req.GetCaCertificate(), Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints(),
		VotePubkey: req.GetVotePubkey(), Credential: prev.GetCredentialRoles()})
	return next
}

// lostName is the new name of a lost node with the name of the new node: name-lost (name-lost2, … when that is
// taken), a valid name of at most 63 characters.
func lostName(taken map[string]bool, name string) string {
	for i := 1; ; i++ {
		suffix := "-lost"
		if i > 1 {
			suffix += strconv.Itoa(i)
		}
		base := strings.TrimRight(name[:min(len(name), 63-len(suffix))], "-")
		if c := base + suffix; !taken[c] {
			return c
		}
	}
}

// NodeNames returns the names of all nodes of the state, also the removed ones (their names stay taken).
func NodeNames(ctx context.Context, q Querier) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT name FROM nodes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}
