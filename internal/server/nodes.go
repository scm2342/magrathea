package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

// SignNodeManifest signs the next manifest with one new node (plans/23), without an offline root, when this node
// is the only voter (the majority alone). With more voters, the voters sign in a round (step 0.6d).
func (a *adminService) SignNodeManifest(ctx context.Context, req *connect.Request[apiv1.SignNodeManifestRequest]) (*connect.Response[apiv1.SignNodeManifestResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, adminRoles); err != nil {
		return nil, err
	}
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	cur := chain.Current()
	refuse := func(format string, args ...any) error {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf(format, args...))
	}
	if len(cur.GetRootPubkey()) > 0 {
		return nil, refuse("the network has an offline root: sign the manifest with the root key (-root-key)")
	}
	voters := manifest.Voters(cur)
	if len(voters) != 1 || !bytes.Equal(voters[0].Key, s.cfg.NodeKey.Public().(ed25519.PublicKey)) {
		return nil, refuse("only the single voter signs the manifest alone; with more voters, the voters sign in a round (not in this version)")
	}
	next := &signv1.Manifest{}
	if err := proto.Unmarshal(req.Msg.GetBody(), next); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("malformed manifest"))
	}
	want := proto.Clone(cur).(*signv1.Manifest)
	if len(next.GetNodes()) != len(cur.GetNodes())+1 {
		return nil, refuse("the manifest must add exactly one node")
	}
	want.Nodes = append(want.Nodes, next.GetNodes()[len(next.GetNodes())-1])
	body, err := chain.Next(want)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(body, req.Msg.GetBody()) {
		return nil, refuse("the manifest is not the next manifest with one new node")
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, s.signer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.SignNodeManifestResponse{Manifest: signed}), nil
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
