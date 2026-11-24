package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

// membership is the Raft membership of the node (internal/raftnode.Node; the fakes of the tests have none).
type membership interface {
	Servers() (map[string]bool, error)
	Leader() string
}

// currentChain returns the manifest chain of the state.
func (s *Server) currentChain(ctx context.Context) (*manifest.Chain, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT signed FROM manifests ORDER BY version`)
	if err != nil {
		return nil, err
	}
	var raws [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return nil, err
		}
		raws = append(raws, raw)
	}
	rows.Close()
	var chain *manifest.Chain
	for _, raw := range raws {
		m := &signv1.Signed{}
		if err := proto.Unmarshal(raw, m); err != nil {
			return nil, err
		}
		if chain == nil {
			chain, err = manifest.New(m, manifest.Fingerprint(m))
		} else {
			err = chain.Append(m)
		}
		if err != nil {
			return nil, err
		}
	}
	if chain == nil {
		return nil, errors.New("server: no manifest")
	}
	return chain, nil
}

// ListNodes returns the server nodes of the state with their Raft membership (plans/23).
func (a *adminService) ListNodes(ctx context.Context, _ *connect.Request[apiv1.ListNodesRequest]) (*connect.Response[apiv1.ListNodesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	cur := chain.Current()
	resp := &apiv1.ListNodesResponse{ManifestVersion: cur.GetVersion(), OfflineRoot: len(cur.GetRootPubkey()) > 0,
		AnsweredBy: s.cfg.NodeID, Fingerprint: hex.EncodeToString(manifest.Fingerprint(chain.Signed(0)[0]))}
	var servers map[string]bool
	leader := ""
	if m, ok := s.cfg.Raft.(membership); ok {
		servers, _ = m.Servers()
		leader = m.Leader()
	}
	api := map[string][]string{}
	for _, n := range cur.GetNodes() {
		api[n.GetId()] = n.GetApiEndpoints()
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT n.id, n.name, n.role, n.ip4, coalesce(v.binary_version, '')
		FROM nodes n LEFT JOIN node_versions v ON v.node_id = n.id WHERE n.state = 'active' ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		n := &apiv1.ServerNode{}
		if err := rows.Scan(&n.Id, &n.Name, &n.Role, &n.Ip4, &n.Version); err != nil {
			return nil, err
		}
		switch voter, ok := servers[n.GetId()]; {
		case servers == nil:
			n.Raft = "unknown"
		case !ok:
			n.Raft = "missing"
		case voter:
			n.Raft = "voter"
		default:
			n.Raft = "nonvoter"
		}
		n.Leader, n.ApiEndpoints = n.GetId() == leader, api[n.GetId()]
		resp.Nodes = append(resp.Nodes, n)
	}
	return connect.NewResponse(resp), rows.Err()
}

// Version is the version of the binary (set by main). The node reports it with its features (plans/23).
var Version = "dev"

// ReportVersion sends the version and the features of this binary to the cluster (ReportNodeVersion), when the
// state has another report of this node. The feature gate of the FSM uses the reports (question 97).
func (s *Server) ReportVersion(ctx context.Context) error {
	features := fsm.Features()
	var version, stored string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT binary_version, features FROM node_versions WHERE node_id = ?`,
		s.cfg.NodeID).Scan(&version, &stored)
	if err == nil && version == Version && stored == strings.Join(features, "\n") {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: s.cfg.NodeID, BinaryVersion: Version, Features: features})
	if err != nil {
		return err
	}
	res, err := s.cfg.Raft.Apply(ctx, entry)
	if err != nil {
		return err
	}
	if res.Rejected() {
		return fmt.Errorf("server: version report rejected: %s", res.Reason)
	}
	s.log.Info("version reported", "version", Version, "features", len(features))
	return nil
}

// SignManifests signs, as a voter of the current manifest, the cluster manifests of the approved change sets
// (plans/23, the signature round without an offline root). The FSM put them into the state "approved" only after
// the approvals; it applies a change set when a majority of the voters signed. It returns the number of
// signatures.
func (s *Server) SignManifests(ctx context.Context) (int, error) {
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
	if !voter {
		return 0, nil
	}
	now := s.cfg.Now().UnixMilli()
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, signed FROM change_sets
		WHERE state = 'approved' AND expires_ms > ? AND base_revision = (SELECT coalesce(max(number), 0) FROM revisions)
		AND id NOT IN (SELECT change_set_id FROM manifest_signatures WHERE node_id = ?) ORDER BY created_ms`, now, s.cfg.NodeID)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id   string
		body []byte
	}
	var todo []pending
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return 0, err
		}
		signed, cs := &signv1.Signed{}, &raftv1.ChangeSet{}
		if proto.Unmarshal(raw, signed) != nil || proto.Unmarshal(signed.GetBody(), cs) != nil {
			continue
		}
		for _, op := range cs.GetOperations() {
			if m := fsm.ManifestOf(op); m != nil {
				todo = append(todo, pending{id, m.GetBody()})
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	for _, p := range todo {
		sig, err := sign.Sign(sign.PurposeManifest, p.body, s.signer)
		if err != nil {
			return done, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SIGN_MANIFEST,
			&raftv1.SignManifest{ChangeSetId: p.id, Signature: sig.GetSignatures()[0], TimeMs: now})
		if err != nil {
			return done, err
		}
		res, err := s.cfg.Raft.Apply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("manifest signature rejected", "change_set", p.id, "reason", res.Reason)
			continue
		}
		s.log.Info("manifest signed", "change_set", p.id)
		done++
	}
	return done, nil
}

// credentialKey returns the credential key of the network (nil: this node is not a credential node now).
func (s *Server) credentialKey() (pub, priv *[32]byte) {
	s.credMu.RLock()
	defer s.credMu.RUnlock()
	return s.cfg.CredentialPub, s.cfg.CredentialPriv
}

func (s *Server) credentialPub() *[32]byte  { p, _ := s.credentialKey(); return p }
func (s *Server) credentialPriv() *[32]byte { _, p := s.credentialKey(); return p }

// HasCredentialKey reports whether this node has the credential key.
func (s *Server) HasCredentialKey() bool {
	pub, priv := s.credentialKey()
	return pub != nil && priv != nil
}

// ShareCredentialKey gives the credential key to each active credential node without its share (plans/07,
// plans/23): sealed to the share key of the node, in the node-signed command ShareCredentialKey. Only a node
// that has the key and is a credential node in the state shares it. It returns the number of shares.
func (s *Server) ShareCredentialKey(ctx context.Context) (int, error) {
	pub, priv := s.credentialKey()
	if pub == nil || priv == nil {
		return 0, nil
	}
	var mine int
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND state = 'active'`,
		s.cfg.NodeID).Scan(&mine); err != nil || mine != 1 {
		return 0, nil // not (yet) in the state, or not a credential node
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT n.id, n.credential_share_pubkey FROM nodes n
		LEFT JOIN credential_key_shares k ON k.node_id = n.id AND k.credential_pubkey = ?
		WHERE n.state = 'active' AND n.credentials = 1 AND n.id != ? AND n.credential_share_pubkey IS NOT NULL
		AND k.node_id IS NULL`, pub[:], s.cfg.NodeID)
	if err != nil {
		return 0, err
	}
	type receiver struct {
		id  string
		key []byte
	}
	var todo []receiver
	for rows.Next() {
		var r receiver
		if err := rows.Scan(&r.id, &r.key); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	for _, r := range todo {
		var to [32]byte
		copy(to[:], r.key)
		sealed, err := box.SealAnonymous(nil, priv[:], &to, rand.Reader)
		if err != nil {
			return done, err
		}
		entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_SHARE_CREDENTIAL_KEY,
			&raftv1.ShareCredentialKey{NodeId: r.id, CredentialPubkey: pub[:], SealedKey: sealed})
		if err != nil {
			return done, err
		}
		res, err := s.cfg.Raft.Apply(ctx, entry)
		if err != nil {
			return done, err
		}
		if res.Rejected() {
			s.log.Warn("credential key share rejected", "node", r.id, "reason", res.Reason)
			continue
		}
		s.log.Info("credential key shared", "node", r.id)
		done++
	}
	return done, nil
}

// OpenCredentialShare takes the credential key from the share of this node in the state (plans/23), when this
// node has no credential key yet. sharePub and sharePriv are the share key of the node. It returns the key when it
// opened a share (the caller stores it), else nil.
func (s *Server) OpenCredentialShare(ctx context.Context, sharePub, sharePriv *[32]byte) (*[32]byte, error) {
	if s.HasCredentialKey() || sharePriv == nil {
		return nil, nil
	}
	var credPub, sealed []byte
	err := s.cfg.State.QueryRowContext(ctx, `SELECT k.credential_pubkey, k.sealed_key FROM credential_key_shares k
		JOIN nodes n ON n.id = k.node_id WHERE k.node_id = ? AND n.credentials = 1 AND n.state = 'active'`,
		s.cfg.NodeID).Scan(&credPub, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, ok := box.OpenAnonymous(nil, sealed, sharePub, sharePriv)
	if !ok || len(raw) != 32 {
		return nil, errors.New("server: the credential key share does not open with the share key of this node")
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(pub[:], p)
	if !bytes.Equal(pub[:], credPub) {
		return nil, errors.New("server: the shared credential key does not match its public key")
	}
	s.credMu.Lock()
	s.cfg.CredentialPub, s.cfg.CredentialPriv = &pub, &priv
	s.credMu.Unlock()
	s.log.Info("credential key received: this node is a credential node")
	return &priv, nil
}
