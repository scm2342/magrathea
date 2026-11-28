package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"google.golang.org/protobuf/proto"
)

// voteSigner returns the signer of the vote key of this node when the manifest m has it (ADR-0048), else nil.
func (s *Server) voteSigner(m *signv1.Manifest) sign.Signer {
	if s.cfg.VoteKey == nil {
		return nil
	}
	pub := s.cfg.VoteKey.Public().(ed25519.PublicKey)
	for _, n := range m.GetNodes() {
		if n.GetId() == s.cfg.NodeID && bytes.Equal(n.GetVotePubkey(), pub) {
			return signer.VoteSigner(s.cfg.VoteKey)
		}
	}
	return nil
}

// manifestSigners returns the signers of a manifest after m: the node key (for the agents before release 0.14) and
// the vote key when m has it.
func (s *Server) manifestSigners(m *signv1.Manifest) []sign.Signer {
	if v := s.voteSigner(m); v != nil {
		return []sign.Signer{v, s.signer}
	}
	return []sign.Signer{s.signer}
}

// manifestSignature returns the signatures of this node for a manifest body after m: of the node key, and of the
// vote key (nil without one).
func (s *Server) manifestSignature(m *signv1.Manifest, body []byte) (*signv1.Signature, *signv1.Signature, error) {
	sig, err := sign.Sign(sign.PurposeManifest, body, s.signer)
	if err != nil {
		return nil, nil, err
	}
	v := s.voteSigner(m)
	if v == nil {
		return sig.GetSignatures()[0], nil, nil
	}
	vote, err := sign.Sign(sign.PurposeManifest, body, v)
	if err != nil {
		return nil, nil, err
	}
	return sig.GetSignatures()[0], vote.GetSignatures()[0], nil
}

// CARotateBefore is the time before the end of the newest CA of a node when the node proposes its next CA
// (question 51, ADR-0047).
const CARotateBefore = 180 * 24 * time.Hour

// caSet is the current CA of the node and its next CA during a rotation (nil: none).
type caSet struct{ current, next pki.Issuer }

// SetCAs sets the CAs of this node (servernode: from the key files that match the manifest).
func (s *Server) SetCAs(current, next pki.Issuer) { s.cas.Store(&caSet{current: current, next: next}) }

func (s *Server) nodeCAs() *caSet {
	if c := s.cas.Load(); c != nil {
		return c
	}
	return &caSet{current: s.cfg.CA}
}

// NewestCA returns the newest CA of this node: the next one during a rotation, else the current one.
func (s *Server) NewestCA() pki.Issuer {
	c := s.nodeCAs()
	if c.next != nil {
		return c.next
	}
	return c.current
}

// signingCA returns the CA that signs now (ADR-0047): the next CA when the overlap L has passed since the state
// accepted it, else the current CA.
func (s *Server) signingCA(ctx context.Context) (pki.Issuer, error) {
	c := s.nodeCAs()
	if c.next == nil {
		return c.current, nil
	}
	fp, err := c.next.Certificate().Fingerprint()
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(fp)
	if err != nil {
		return nil, err
	}
	var since sql.NullInt64
	err = s.cfg.State.QueryRowContext(ctx, `SELECT since_ms FROM node_cas WHERE fingerprint = ? AND state = 'active'`,
		raw).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !since.Valid) {
		return c.current, nil // not in the state yet
	}
	if err != nil {
		return nil, err
	}
	l, err := s.Overlap(ctx)
	if err != nil {
		return nil, err
	}
	if !s.cfg.Now().Before(time.UnixMilli(since.Int64).Add(l)) {
		return c.next, nil
	}
	return c.current, nil
}

// Overlap returns L of ADR-0047: the largest lifetime of a certificate in the network (the profiles, the
// unmanaged devices and the node certificates).
func (s *Server) Overlap(ctx context.Context) (time.Duration, error) {
	if s.cfg.CAOverlap > 0 {
		return s.cfg.CAOverlap, nil
	}
	l := max(NodeCertLifetime, operationalLifetime(defaultOutageBudget), defaultBootstrapLifetime)
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT outage_budget_ms, bootstrap_lifetime_ms FROM profiles`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var budget, boot int64
		if err := rows.Scan(&budget, &boot); err != nil {
			return 0, err
		}
		l = max(l, operationalLifetime(time.Duration(budget)*time.Millisecond), time.Duration(boot)*time.Millisecond)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var unmanaged int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT unmanaged_max_lifetime_ms FROM networks`).Scan(&unmanaged); err != nil {
		return 0, err
	}
	return max(l, time.Duration(unmanaged)*time.Millisecond), nil
}

// ProposeCARotation proposes next as the next CA of this node (ProposeCARotation): the next manifest, signed by
// this node when it is a voter. With the signatures, the state accepts it at once; else it waits for the voters
// (SignCARotations) or the offline root (admin node rotate-ca).
func (s *Server) ProposeCARotation(ctx context.Context, next pki.Issuer) error {
	pem, err := next.Certificate().MarshalPEM()
	if err != nil {
		return err
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return err
	}
	m := proto.Clone(chain.Current()).(*signv1.Manifest)
	manifest.RotationEdit(s.cfg.NodeID, pem)(m)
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
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_PROPOSE_CA_ROTATION,
		&raftv1.ProposeCARotation{NextCaCertificate: pem, Manifest: signed})
	if err != nil {
		return err
	}
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: the CA rotation was refused: %s", res.Reason)
	}
	s.log.Info("CA rotation proposed", "manifest_version", chain.Current().GetVersion()+1)
	return nil
}

// CARotationWaiting reports whether the state has a proposed rotation of this node that follows the current
// manifest (a proposal after another manifest change can not be accepted: the node proposes again).
func (s *Server) CARotationWaiting(ctx context.Context) (bool, error) {
	var raw []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT manifest FROM ca_rotations WHERE node_id = ?`, s.cfg.NodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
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
	return err == nil, nil
}

// SignCARotations signs, as a voter in a network without an offline root, the proposed rotations of the other
// nodes (ADR-0047). It returns the number of signatures.
func (s *Server) SignCARotations(ctx context.Context) (int, error) {
	var manifests int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM manifests`).Scan(&manifests); err != nil || manifests == 0 {
		return 0, err // a new node before the snapshot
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
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT node_id, manifest FROM ca_rotations WHERE node_id != ?
		AND node_id NOT IN (SELECT node_id FROM ca_rotation_signatures WHERE voter_id = ?) ORDER BY node_id`,
		s.cfg.NodeID, s.cfg.NodeID)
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
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SIGN_CA_ROTATION,
			&raftv1.SignCARotation{NodeId: p.node, Signature: sig, VoteSignature: vote})
		if err != nil {
			return done, err
		}
		res, err := s.raftApply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("CA rotation signature rejected", "node", p.node, "reason", res.Reason)
			continue
		}
		s.log.Info("CA rotation signed", "node", p.node)
		done++
	}
	return done, nil
}
