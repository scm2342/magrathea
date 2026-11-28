package server

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// KeyOverlap is the time after a rotation of the node keys (F11c, ADR-0048) in which the node also shows its old
// TLS pin, and the other nodes accept it.
const KeyOverlap = 30 * 24 * time.Hour

// KeysMaxAge: node list warns when the keys of a node are older (question 160).
const KeysMaxAge = 2 * 365 * 24 * time.Hour

// NodeKeysRequested reports whether an admin asked this node for new keys and no proposal that follows the current
// manifest waits.
func (s *Server) NodeKeysRequested(ctx context.Context) (bool, error) {
	var raw []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT manifest FROM key_rotations WHERE node_id = ?`, s.cfg.NodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if raw == nil {
		return true, nil
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return false, err
	}
	signed := &signv1.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil {
		return false, err
	}
	_, err = chain.CheckNext(signed)
	return err != nil, nil // a stale proposal: propose again
}

// ProposeNodeKeys proposes the new keys of this node (ProposeNodeKeys): the keys with their proof, and the next
// manifest, signed by the current keys of this node when it is a voter.
func (s *Server) ProposeNodeKeys(ctx context.Context, key, vote ed25519.PrivateKey) error {
	pin, err := tlspin.Pin(key.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	k := &signv1.NodeKeys{Version: 1, NodeId: s.cfg.NodeID, ApiPubkey: key.Public().(ed25519.PublicKey), TlsSpkiHash: pin,
		VotePubkey: vote.Public().(ed25519.PublicKey), CreatedMs: s.cfg.Now().UnixMilli()}
	keys, err := sign.SignMessage(sign.PurposeNodeKeys, k, signer.NodeSigner(key), signer.VoteSigner(vote))
	if err != nil {
		return err
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return err
	}
	m := proto.Clone(chain.Current()).(*signv1.Manifest)
	manifest.KeysEdit(s.cfg.NodeID, k.GetApiPubkey(), k.GetTlsSpkiHash(), k.GetVotePubkey())(m)
	body, err := chain.Next(m)
	if err != nil {
		return err
	}
	signed := &signv1.Signed{Body: body}
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == s.cfg.NodeID && n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			if signed, err = sign.Sign(sign.PurposeManifest, body, s.manifestSigners(chain.Current())...); err != nil {
				return err
			}
		}
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_PROPOSE_NODE_KEYS,
		&raftv1.ProposeNodeKeys{Keys: keys, Manifest: signed})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: the new node keys were refused: %s", res.Reason)
	}
	s.log.Info("new node keys proposed", "manifest_version", chain.Current().GetVersion()+1)
	return nil
}

// SignNodeKeysRound signs, as a voter in a network without an offline root, the proposed keys of the other
// nodes. It returns the number of signatures.
func (s *Server) SignNodeKeysRound(ctx context.Context) (int, error) {
	var manifests int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM manifests`).Scan(&manifests); err != nil || manifests == 0 {
		return 0, err
	}
	chain, err := s.currentChain(ctx)
	if err != nil || len(chain.Current().GetRootPubkey()) > 0 {
		return 0, err
	}
	voter := false
	for _, n := range chain.Current().GetNodes() {
		voter = voter || (n.GetId() == s.cfg.NodeID && n.GetRole() == signv1.ManifestNode_ROLE_VOTER)
	}
	if !voter {
		return 0, nil
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT node_id, manifest FROM key_rotations WHERE node_id != ?
		AND manifest IS NOT NULL AND node_id NOT IN (SELECT node_id FROM key_rotation_signatures WHERE voter_id = ?)
		ORDER BY node_id`, s.cfg.NodeID, s.cfg.NodeID)
	if err != nil {
		return 0, err
	}
	type pending struct {
		node string
		body []byte
	}
	var todo []pending
	for rows.Next() {
		var node string
		var raw []byte
		if err := rows.Scan(&node, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		signed := &signv1.Signed{}
		if proto.Unmarshal(raw, signed) == nil {
			todo = append(todo, pending{node, signed.GetBody()})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	for _, p := range todo {
		sig, vote, err := s.manifestSignature(chain.Current(), p.body)
		if err != nil {
			return done, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SIGN_NODE_KEYS,
			&raftv1.SignNodeKeys{NodeId: p.node, Signature: sig, VoteSignature: vote})
		if err != nil {
			return done, err
		}
		res, err := s.raftApply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("node keys signature rejected", "node", p.node, "reason", res.Reason)
			continue
		}
		s.log.Info("new node keys signed", "node", p.node)
		done++
	}
	return done, nil
}

// nodeKeysInfo fills the node keys of a node of node list (F11c).
func (s *Server) nodeKeysInfo(ctx context.Context, n *apiv1.ServerNode) error {
	err := s.cfg.State.QueryRowContext(ctx, `SELECT coalesce((SELECT rotated_ms FROM node_keys WHERE node_id = nodes.id),
		created_ms) FROM nodes WHERE id = ?`, n.GetId()).Scan(&n.KeysSinceMs)
	if err != nil {
		return err
	}
	var keys []byte
	err = s.cfg.State.QueryRowContext(ctx, `SELECT keys FROM key_rotations WHERE node_id = ?`, n.GetId()).Scan(&keys)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	n.KeysRequested = true
	if keys != nil {
		n.ProposedKeys = &signv1.Signed{}
		return proto.Unmarshal(keys, n.ProposedKeys)
	}
	return nil
}

// keysWarnings returns the warnings for the node keys of node list: older than KeysMaxAge, or new keys that wait
// for the root.
func keysWarnings(nodes []*apiv1.ServerNode, root bool, now time.Time) []string {
	var out []string
	for _, n := range nodes {
		if since := time.UnixMilli(n.GetKeysSinceMs()); n.GetKeysSinceMs() > 0 && now.Sub(since) > KeysMaxAge {
			out = append(out, fmt.Sprintf("the keys of the server node %s are from %s, older than 2 years: rotate "+
				"them (magrathea admin node rotate-keys %s)", n.GetName(), since.UTC().Format(time.DateOnly), n.GetName()))
		}
		if n.GetProposedKeys() != nil && root {
			out = append(out, fmt.Sprintf("the new keys of the server node %s wait for the signature of the offline "+
				"root: magrathea admin node rotate-keys %s", n.GetName(), n.GetName()))
		}
	}
	return out
}

// OwnNodeCert returns the NodeCert of the root for the current node key of this node from the state (after a
// rotation of the keys), or nil.
func (s *Server) OwnNodeCert(ctx context.Context) (*signv1.Signed, error) {
	var raw []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT signed FROM node_certs WHERE node_id = ?`, s.cfg.NodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	nc := &signv1.Signed{}
	return nc, proto.Unmarshal(raw, nc)
}
