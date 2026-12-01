package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// requestNodeKeys asks a server node for new keys (operation 45, F11c, ADR-0048): the node proposes them.
func (c *changeSet) requestNodeKeys(ctx context.Context, o *raftv1.RequestNodeKeys) error {
	if err := c.require(rolesAdmin, "RequestNodeKeys"); err != nil {
		return err
	}
	if _, _, err := c.activeNode(ctx, o.GetNodeId()); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM key_rotations WHERE node_id = ?`, o.GetNodeId()); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT INTO key_rotations (node_id, network_id, requested_ms) VALUES (?, ?, ?)`, o.GetNodeId(),
		c.net.id, c.now)
}

// parseNodeKeys checks the new keys of the node with their proof: both new keys signed them.
func parseNodeKeys(s *signv1.Signed, node string, oldKey []byte) (*signv1.NodeKeys, error) {
	k := &signv1.NodeKeys{}
	if err := proto.Unmarshal(s.GetBody(), k); err != nil {
		return nil, reject("malformed NodeKeys")
	}
	switch {
	case k.GetNodeId() != node:
		return nil, reject("the new keys are of node %s, not %s", k.GetNodeId(), node)
	case len(k.GetApiPubkey()) != 32 || len(k.GetVotePubkey()) != 32 || len(k.GetTlsSpkiHash()) != 32:
		return nil, reject("the new keys: key sizes")
	case bytes.Equal(k.GetApiPubkey(), oldKey) || bytes.Equal(k.GetApiPubkey(), k.GetVotePubkey()):
		return nil, reject("the new keys must be new and different")
	}
	key := func(b []byte) sign.PublicKey {
		return sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: b}
	}
	if err := sign.VerifyAll(sign.PurposeNodeKeys, s, key(k.GetApiPubkey()), key(k.GetVotePubkey())); err != nil {
		return nil, reject("the proof of the new keys: %v", err)
	}
	return k, nil
}

// applyProposeNodeKeys is the proposal of the new keys of the signing node after a request (ADR-0048). With the
// signatures, the manifest is accepted at once; else it waits for SignNodeKeys or ApproveNodeKeys.
func applyProposeNodeKeys(ctx context.Context, a *apply) error {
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
	p := &raftv1.ProposeNodeKeys{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ProposeNodeKeys")
	}
	node := a.env.GetSigner()
	var requested int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM key_rotations WHERE node_id = ?`, node).Scan(&requested); err != nil {
		return err
	}
	if requested == 0 {
		return reject("no request of new keys for node %s (magrathea admin node rotate-keys)", node)
	}
	var oldKey []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ?`, node).Scan(&oldKey); err != nil {
		return err
	}
	k, err := parseNodeKeys(p.GetKeys(), node, oldKey)
	if err != nil {
		return err
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	next, err := chain.CheckNext(p.GetManifest())
	if err != nil {
		return reject("the manifest: %v", err)
	}
	want := proto.Clone(chain.Current()).(*signv1.Manifest)
	manifest.KeysEdit(node, k.GetApiPubkey(), k.GetTlsSpkiHash(), k.GetVotePubkey())(want)
	roles, err := credentialRolesGate(ctx, a)
	if err != nil {
		return err
	}
	if !sameContent(next, want, roles) {
		return reject("the manifest is not the new keys of node %s", node)
	}
	keysRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetKeys())
	if err != nil {
		return err
	}
	signed := &signv1.Signed{Body: p.GetManifest().GetBody(), Signatures: p.GetManifest().GetSignatures()}
	if err := chain.Append(proto.Clone(signed).(*signv1.Signed)); err == nil {
		return acceptNodeKeys(ctx, a, net.id, node, next.GetVersion(), signed, k, nil, now)
	} else if !errors.Is(err, sign.ErrMissingSignatures) {
		return reject("the manifest: %v", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM key_rotation_signatures WHERE node_id = ?`, node); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE key_rotations SET keys = ?, manifest = ?, proposed_ms = ? WHERE node_id = ?`,
		keysRaw, raw, now, node)
	return err
}

// acceptNodeKeys stores the manifest with the new keys of the node and the keys in the state; the old pin stays
// for the overlap, and the NodeCert of the root (nil: none) for the join descriptors.
func acceptNodeKeys(ctx context.Context, a *apply, netID, node string, version uint64, signed *signv1.Signed,
	k *signv1.NodeKeys, nodeCert *signv1.Signed, now int64) error {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(signed.GetBody())
	var oldPin, oldKey []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT tls_spki_hash, api_pubkey FROM nodes WHERE id = ?`, node).Scan(&oldPin,
		&oldKey); err != nil {
		return err
	}
	if a.rotated == nil {
		a.rotated = map[string][]byte{}
	}
	a.rotated[node] = oldKey
	stmts := []stmt{
		{`INSERT INTO manifests VALUES (?, ?, ?, ?)`, []any{netID, version, raw, bodyHash[:]}},
		{`UPDATE nodes SET api_pubkey = ?, tls_spki_hash = ? WHERE id = ?`, []any{k.GetApiPubkey(), k.GetTlsSpkiHash(), node}},
		{`INSERT OR REPLACE INTO node_keys VALUES (?, ?, ?)`, []any{node, now, oldPin}},
		{`DELETE FROM key_rotations WHERE node_id = ?`, []any{node}},
		{`DELETE FROM node_certs WHERE node_id = ?`, []any{node}},
	}
	if nodeCert != nil {
		nc, err := proto.MarshalOptions{Deterministic: true}.Marshal(nodeCert)
		if err != nil {
			return err
		}
		stmts = append(stmts, stmt{`INSERT INTO node_certs VALUES (?, ?)`, []any{node, nc}})
	}
	for _, s := range stmts {
		if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	return nil
}

// pendingNodeKeys returns the proposed keys of the node and the manifest with the signatures of the voters.
func pendingNodeKeys(ctx context.Context, a *apply, node string) (*signv1.NodeKeys, *signv1.Signed, error) {
	var keysRaw, raw []byte
	err := a.tx.QueryRowContext(ctx, `SELECT keys, manifest FROM key_rotations WHERE node_id = ? AND manifest IS NOT NULL`,
		node).Scan(&keysRaw, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, reject("no proposed keys of node %s", node)
	}
	if err != nil {
		return nil, nil, err
	}
	ks, signed, k := &signv1.Signed{}, &signv1.Signed{}, &signv1.NodeKeys{}
	if err := proto.Unmarshal(keysRaw, ks); err != nil {
		return nil, nil, err
	}
	if err := proto.Unmarshal(ks.GetBody(), k); err != nil {
		return nil, nil, err
	}
	if err := proto.Unmarshal(raw, signed); err != nil {
		return nil, nil, err
	}
	stored, err := storedSignatures(ctx, a, `SELECT signature, vote_signature FROM key_rotation_signatures WHERE node_id = ?
		ORDER BY voter_id`, node)
	if err != nil {
		return nil, nil, err
	}
	signed.Signatures = append(signed.Signatures, stored...)
	return k, signed, nil
}

// tryNodeKeys accepts the proposed keys with the signatures of signed when they are enough. A proposal after
// another manifest change goes back to the request: the node proposes again. It reports whether it accepted.
func tryNodeKeys(ctx context.Context, a *apply, netID, node string, k *signv1.NodeKeys, signed, nodeCert *signv1.Signed,
	now int64) (bool, error) {
	chain, err := loadChain(ctx, a, netID)
	if err != nil {
		return false, err
	}
	m, err := chain.CheckNext(signed)
	if err != nil {
		_, err := a.tx.ExecContext(ctx, `UPDATE key_rotations SET keys = NULL, manifest = NULL, proposed_ms = NULL
			WHERE node_id = ?`, node)
		return false, err
	}
	if err := chain.Append(proto.Clone(signed).(*signv1.Signed)); err != nil {
		if errors.Is(err, sign.ErrMissingSignatures) {
			return false, nil
		}
		return false, reject("the manifest: %v", err)
	}
	return true, acceptNodeKeys(ctx, a, netID, node, m.GetVersion(), signed, k, nodeCert, now)
}

// applySignNodeKeys is the signature of a voter for the proposed keys of a node (a network without an offline
// root).
func applySignNodeKeys(ctx context.Context, a *apply) error {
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
	p := &raftv1.SignNodeKeys{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed SignNodeKeys")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	if len(chain.Current().GetRootPubkey()) > 0 {
		return reject("the network has an offline root: the root signs the new keys (magrathea admin node rotate-keys)")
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
	k, signed, err := pendingNodeKeys(ctx, a, p.GetNodeId())
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeManifest, &signv1.Signed{Body: signed.GetBody(),
		Signatures: []*signv1.Signature{p.GetSignature()}}, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: key}); err != nil {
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
	if _, err := a.tx.ExecContext(ctx, `INSERT OR REPLACE INTO key_rotation_signatures VALUES (?, ?, ?, ?)`,
		p.GetNodeId(), a.env.GetSigner(), raw, voteRaw); err != nil {
		return err
	}
	signed.Signatures = append(signed.Signatures, p.GetSignature())
	if voteRaw != nil {
		signed.Signatures = append(signed.Signatures, p.GetVoteSignature())
	}
	_, err = tryNodeKeys(ctx, a, net.id, p.GetNodeId(), k, signed, nil, now)
	return err
}

// approveNodeKeys is the signature of the offline root for the proposed keys of a node (operation 46): the
// manifest, and the NodeCert of the new node key.
func (c *changeSet) approveNodeKeys(ctx context.Context, o *raftv1.ApproveNodeKeys) error {
	if err := c.require(rolesAdmin, "ApproveNodeKeys"); err != nil {
		return err
	}
	k, signed, err := pendingNodeKeys(ctx, c.apply, o.GetNodeId())
	if err != nil {
		return err
	}
	if !bytes.Equal(o.GetManifest().GetBody(), signed.GetBody()) {
		return reject("the manifest is not the proposed new keys of node %s", o.GetNodeId())
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	root := chain.Current().GetRootPubkey()
	if len(root) == 0 {
		return reject("the network has no offline root: the voters sign the new keys")
	}
	nc := &signv1.NodeCert{}
	if err := proto.Unmarshal(o.GetNodeCert().GetBody(), nc); err != nil || nc.GetNodeId() != o.GetNodeId() ||
		!bytes.Equal(nc.GetNodePubkey(), k.GetApiPubkey()) || !bytes.Equal(nc.GetNetworkFingerprint(), manifest.Fingerprint(chain.Signed(0)[0])) ||
		sign.VerifyAll(sign.PurposeNodeCert, o.GetNodeCert(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: root}) != nil {
		return reject("the NodeCert of the root is not for the new node key of node %s", o.GetNodeId())
	}
	if c.manifestOps++; c.manifestOps > 1 {
		return reject("a change set can change the cluster manifest only once")
	}
	signed.Signatures = append(signed.Signatures, o.GetManifest().GetSignatures()...)
	ok, err := tryNodeKeys(ctx, c.apply, c.net.id, o.GetNodeId(), k, signed, o.GetNodeCert(), c.now)
	if err == nil && !ok {
		return reject("the proposed keys do not follow the current manifest, or the manifest needs the signature of the root")
	}
	return err
}
