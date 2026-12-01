package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// sameContent reports whether two manifests have the same content (each field but the version and the chain).
func sameContent(a, b *signv1.Manifest, credentialRoles bool) bool {
	content := func(m *signv1.Manifest) *signv1.Manifest {
		c := &signv1.Manifest{RootPubkey: m.GetRootPubkey(), Nodes: m.GetNodes(),
			RemovedCaFingerprints: m.GetRemovedCaFingerprints(), ConfigAgreementOff: m.GetConfigAgreementOff()}
		if credentialRoles { // S-10: a rotation can not turn the credential nodes off (behind the gate)
			c.CredentialRoles = m.GetCredentialRoles()
		}
		return c
	}
	return proto.Equal(content(a), content(b))
}

// rotationTime is the time of a rotation entry: the seal of the entry, not before the newest time of the state. A
// later time only delays the switch of the node to the new CA (ADR-0047).
func rotationTime(a *apply) (int64, error) {
	if !a.sealed {
		return 0, reject("a CA rotation needs the seal of the entry (feature %s)", featureEnvelopeSeal)
	}
	return max(a.env.GetSubmittedMs(), a.hwm), nil
}

// checkRotation checks the rotation of the CA of the node to next at the time now against the current manifest of
// chain: the new CA, and that the CA that leaves the manifest has expired. It returns the edit, the new CA and its
// fingerprint, and the fingerprint of the CA that leaves (nil: none).
func checkRotation(ctx context.Context, a *apply, chain *manifest.Chain, node string, next []byte,
	now int64) (cert.Certificate, []byte, []byte, error) {
	var mn *signv1.ManifestNode
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == node {
			mn = n
		}
	}
	if mn == nil {
		return nil, nil, nil, reject("node %s is not in the manifest", node)
	}
	ca, fp, err := parseNodeCA(next, now)
	if err != nil {
		return nil, nil, nil, reject("the next CA: %v", asRejection(err).reason)
	}
	var used int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM node_cas WHERE fingerprint = ?`, fp).Scan(&used); err != nil {
		return nil, nil, nil, err
	}
	if used > 0 {
		return nil, nil, nil, reject("the next CA is known already")
	}
	var leaves []byte
	if len(mn.GetNextCaCertificate()) > 0 {
		old, _, err := cert.UnmarshalCertificateFromPEM(mn.GetCaCertificate())
		if err != nil {
			return nil, nil, nil, reject("the current CA of node %s: %v", node, err)
		}
		if !old.Expired(time.UnixMilli(now)) {
			return nil, nil, nil, reject("the CA of node %s that leaves the manifest has not expired (it ends on %s): "+
				"certificates of it can be valid", node, old.NotAfter().UTC().Format(time.DateOnly))
		}
		f, err := old.Fingerprint()
		if err != nil {
			return nil, nil, nil, err
		}
		leaves = []byte(f)
	}
	return ca, fp, leaves, nil
}

// acceptRotation stores the signed manifest of the rotation of the node and its CAs: the new CA from now, the CA
// that leaves is removed. The waiting proposal goes.
func acceptRotation(ctx context.Context, a *apply, netID, node string, version uint64, signed *signv1.Signed,
	ca cert.Certificate, fp, leaves []byte, now int64) error {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(signed.GetBody())
	pem, err := ca.MarshalPEM()
	if err != nil {
		return err
	}
	for _, s := range []stmt{
		{`INSERT INTO manifests VALUES (?, ?, ?, ?)`, []any{netID, version, raw, bodyHash[:]}},
		{`INSERT INTO node_cas (fingerprint, network_id, node_id, certificate, not_after_ms, state, since_ms)
			VALUES (?, ?, ?, ?, ?, 'active', ?)`, []any{fp, netID, node, pem, ca.NotAfter().UnixMilli(), now}},
		{`DELETE FROM ca_rotations WHERE node_id = ?`, []any{node}},
	} {
		if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	if leaves != nil {
		if _, err := a.tx.ExecContext(ctx, `UPDATE node_cas SET state = 'removed' WHERE node_id = ? AND lower(hex(fingerprint)) = ?`,
			node, string(leaves)); err != nil {
			return err
		}
	}
	return nil
}

// applyProposeCARotation is the proposal of the next CA of the signing node (ADR-0047). With the signatures of the
// proposal (a majority of the voters, or the root) the manifest is accepted at once; else it waits for
// SignCARotation or ApproveCARotation. A new proposal of the node replaces a waiting one.
func applyProposeCARotation(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	now, err := rotationTime(a)
	if err != nil {
		return err
	}
	p := &raftv1.ProposeCARotation{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ProposeCARotation")
	}
	node := a.env.GetSigner()
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	ca, fp, leaves, err := checkRotation(ctx, a, chain, node, p.GetNextCaCertificate(), now)
	if err != nil {
		return err
	}
	next, err := chain.CheckNext(p.GetManifest())
	if err != nil {
		return reject("the manifest: %v", err)
	}
	want := proto.Clone(chain.Current()).(*signv1.Manifest)
	manifest.RotationEdit(node, p.GetNextCaCertificate())(want)
	roles, err := credentialRolesGate(ctx, a)
	if err != nil {
		return err
	}
	if !sameContent(next, want, roles) {
		return reject("the manifest is not the rotation of the CA of node %s", node)
	}
	signed := &signv1.Signed{Body: p.GetManifest().GetBody(), Signatures: p.GetManifest().GetSignatures()}
	if err := chain.Append(proto.Clone(signed).(*signv1.Signed)); err == nil {
		return acceptRotation(ctx, a, net.id, node, next.GetVersion(), signed, ca, fp, leaves, now)
	} else if !errors.Is(err, sign.ErrMissingSignatures) {
		return reject("the manifest: %v", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM ca_rotations WHERE node_id = ?`, node); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO ca_rotations VALUES (?, ?, ?, ?, ?)`, node, net.id,
		p.GetNextCaCertificate(), raw, now)
	return err
}

// pendingRotation returns the waiting proposal of the node: the next CA and the signed manifest with the
// signatures of the voters (SignCARotation).
func pendingRotation(ctx context.Context, a *apply, node string) ([]byte, *signv1.Signed, error) {
	var next, raw []byte
	err := a.tx.QueryRowContext(ctx, `SELECT next_ca, manifest FROM ca_rotations WHERE node_id = ?`, node).Scan(&next, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, reject("no proposed rotation of the CA of node %s", node)
	}
	if err != nil {
		return nil, nil, err
	}
	signed := &signv1.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		return nil, nil, err
	}
	stored, err := storedSignatures(ctx, a, `SELECT signature, vote_signature FROM ca_rotation_signatures WHERE node_id = ?
		ORDER BY voter_id`, node)
	if err != nil {
		return nil, nil, err
	}
	signed.Signatures = append(signed.Signatures, stored...)
	return next, signed, nil
}

// tryRotation accepts the waiting rotation of the node with the signatures of signed, when they are enough. A
// proposal that does not follow the current manifest any more (another manifest came first) goes: the node
// proposes again.
func tryRotation(ctx context.Context, a *apply, netID, node string, next []byte, signed *signv1.Signed, now int64) error {
	chain, err := loadChain(ctx, a, netID)
	if err != nil {
		return err
	}
	m, err := chain.CheckNext(signed)
	if err != nil {
		_, err := a.tx.ExecContext(ctx, `DELETE FROM ca_rotations WHERE node_id = ?`, node)
		return err
	}
	ca, fp, leaves, err := checkRotation(ctx, a, chain, node, next, now)
	if err != nil {
		return err
	}
	if err := chain.Append(proto.Clone(signed).(*signv1.Signed)); err != nil {
		if errors.Is(err, sign.ErrMissingSignatures) {
			return nil
		}
		return reject("the manifest: %v", err)
	}
	return acceptRotation(ctx, a, netID, node, m.GetVersion(), signed, ca, fp, leaves, now)
}

// applySignCARotation is the signature of a voter for the waiting rotation of a node (a network without an offline
// root, ADR-0047).
func applySignCARotation(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	now, err := rotationTime(a)
	if err != nil {
		return err
	}
	p := &raftv1.SignCARotation{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed SignCARotation")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	if len(chain.Current().GetRootPubkey()) > 0 {
		return reject("the network has an offline root: the root signs the rotation (magrathea admin node rotate-ca)")
	}
	var key, voteKey []byte
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == a.env.GetSigner() && n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			key, voteKey = n.GetApiPubkey(), n.GetVotePubkey()
		}
	}
	if key == nil {
		return reject("node %s is not a voter", a.env.GetSigner())
	}
	next, signed, err := pendingRotation(ctx, a, p.GetNodeId())
	if err != nil {
		return err
	}
	pub := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}
	if err := sign.VerifyAll(sign.PurposeManifest, &signv1.Signed{Body: signed.GetBody(),
		Signatures: []*signv1.Signature{p.GetSignature()}}, pub); err != nil {
		return reject("the manifest signature: %v", err)
	}
	voteRaw, err := voteSignature(signed.GetBody(), voteKey, p.GetVoteSignature())
	if err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetSignature())
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT OR REPLACE INTO ca_rotation_signatures (node_id, voter_id, signature,
		vote_signature) VALUES (?, ?, ?, ?)`, p.GetNodeId(), a.env.GetSigner(), raw, voteRaw); err != nil {
		return err
	}
	signed.Signatures = append(signed.Signatures, p.GetSignature())
	if voteRaw != nil {
		signed.Signatures = append(signed.Signatures, p.GetVoteSignature())
	}
	return tryRotation(ctx, a, net.id, p.GetNodeId(), next, signed, now)
}

// approveCARotation is the signature of the offline root for the waiting rotation of a node (operation 44,
// ADR-0047).
func (c *changeSet) approveCARotation(ctx context.Context, o *raftv1.ApproveCARotation) error {
	if err := c.require(rolesAdmin, "ApproveCARotation"); err != nil {
		return err
	}
	next, signed, err := pendingRotation(ctx, c.apply, o.GetNodeId())
	if err != nil {
		return err
	}
	if !bytes.Equal(o.GetManifest().GetBody(), signed.GetBody()) {
		return reject("the manifest is not the proposed rotation of the CA of node %s", o.GetNodeId())
	}
	signed.Signatures = append(signed.Signatures, o.GetManifest().GetSignatures()...)
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	if _, err := chain.CheckNext(signed); err != nil {
		return reject("the proposed rotation does not follow the current manifest: %v", err)
	}
	if c.manifestOps++; c.manifestOps > 1 {
		return reject("a change set can change the cluster manifest only once")
	}
	return tryRotationOrReject(ctx, c.apply, c.net.id, o.GetNodeId(), next, signed, c.now)
}

// tryRotationOrReject is tryRotation for a change set: without enough signatures, it is a rejection.
func tryRotationOrReject(ctx context.Context, a *apply, netID, node string, next []byte, signed *signv1.Signed, now int64) error {
	if err := tryRotation(ctx, a, netID, node, next, signed, now); err != nil {
		return err
	}
	var waiting int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM ca_rotations WHERE node_id = ?`, node).Scan(&waiting); err != nil {
		return err
	}
	if waiting > 0 {
		return reject("the manifest of the rotation needs the signature of the offline root")
	}
	return nil
}
