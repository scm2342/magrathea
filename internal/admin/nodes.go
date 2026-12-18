package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nodejoin"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// Nodes returns the server nodes with their Raft membership (plans/23).
func (c *Client) Nodes(ctx context.Context) (*apiv1.ListNodesResponse, error) {
	var out *apiv1.ListNodesResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListNodes(ctx, connect.NewRequest(&apiv1.ListNodesRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// AddNodeOp makes the operation of AddNode (the web GUI shows its review first): it adds the server node of the request
// text (MGN1:…) with the role (voter or nonvoter) (plans/23, question 95). The next manifest with the node is signed by
// the offline root (root; necessary when the network has one). Without a root, a majority of the voter nodes signs it
// after the approvals; AddNode waits for it up to one minute. The change set is critical (step-up, four-eyes). It
// returns the revision.
func (c *Client) AddNodeOp(ctx context.Context, requestText, role string, root sign.Signer) (proto.Message, error) {
	signedReq, req, err := nodejoin.Parse(requestText)
	if err != nil {
		return nil, err
	}
	if role == "" { // a voter until the voter target, then a non-voter (question 96)
		nodes, err := c.Nodes(ctx)
		if err != nil {
			return nil, err
		}
		voters := 0
		for _, n := range nodes.GetNodes() {
			if n.GetRole() == "voter" {
				voters++
			}
		}
		role = "nonvoter"
		if voters < int(nodes.GetVoterTarget()) {
			role = "voter"
		}
	}
	r, err := manifestRole(role)
	if err != nil {
		return nil, err
	}
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		next.Nodes = append(next.Nodes, &signv1.ManifestNode{Id: req.GetNodeId(), Name: req.GetName(), Role: r,
			ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(), CaCertificate: req.GetCaCertificate(),
			Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints(), VotePubkey: req.GetVotePubkey(),
			Credential: r == signv1.ManifestNode_ROLE_VOTER && next.GetCredentialRoles()}) // S-10: as the state machine
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.AddNode{Request: signedReq, Role: role, Manifest: m}, nil
}

// AddNode is AddNodeOp, submitted (it waits up to one minute for the signatures of the voters).
func (c *Client) AddNode(ctx context.Context, requestText, role string, root sign.Signer) (uint64, error) {
	op, err := c.AddNodeOp(ctx, requestText, role, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetNodeRoleOp makes the operation of SetNodeRole (the web GUI shows its review first): it promotes (voter) or demotes
// (nonvoter) the server node name (plans/23): a critical change set with the next manifest, as AddNode.
func (c *Client) SetNodeRoleOp(ctx context.Context, name, role string, root sign.Signer) (proto.Message, error) {
	r, err := manifestRole(role)
	if err != nil {
		return nil, err
	}
	var id string
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		n, err := nodeByName(next, name)
		if err != nil {
			return err
		}
		id, n.Role = n.GetId(), r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.SetNodeRole{NodeId: id, Role: role, Manifest: m}, nil
}

// SetNodeRole is SetNodeRoleOp, submitted (it waits up to one minute for the signatures of the voters).
func (c *Client) SetNodeRole(ctx context.Context, name, role string, root sign.Signer) (uint64, error) {
	op, err := c.SetNodeRoleOp(ctx, name, role, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetConfigAgreementOp makes the operation of SetConfigAgreement (the web GUI shows its review first): it turns the
// agreement of a second node on the configuration of the agents on or off (ADR-0043): the next manifest has the switch
// (critical; with an offline root, root signs it).
func (c *Client) SetConfigAgreementOp(ctx context.Context, enabled bool, root sign.Signer) (proto.Message, error) {
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		if next.GetConfigAgreementOff() != enabled {
			return fmt.Errorf("admin: the agreement of a second node is %s already", map[bool]string{true: "on", false: "off"}[enabled])
		}
		next.ConfigAgreementOff = !enabled
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.SetConfigAgreement{Enabled: enabled, Manifest: m}, nil
}

// SetConfigAgreement is SetConfigAgreementOp, submitted (it waits up to one minute for the signatures of the voters).
func (c *Client) SetConfigAgreement(ctx context.Context, enabled bool, root sign.Signer) (uint64, error) {
	op, err := c.SetConfigAgreementOp(ctx, enabled, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetEntitlementsOp makes the operation of SetEntitlements (ADR-0052, question 179): the next manifest requires (or
// not) the entitlements in the signers; the voters sign it, and with an offline root also root.
func (c *Client) SetEntitlementsOp(ctx context.Context, required bool, root sign.Signer) (proto.Message, error) {
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		if next.GetEntitlementsRequired() == required {
			return fmt.Errorf("admin: the requirement of the entitlements is %s already", map[bool]string{true: "on", false: "off"}[required])
		}
		next.EntitlementsRequired = required
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.SetEntitlements{Required: required, Manifest: m}, nil
}

// SetEntitlements is SetEntitlementsOp, submitted (it waits up to one minute for the signatures of the voters).
func (c *Client) SetEntitlements(ctx context.Context, required bool, root sign.Signer) (uint64, error) {
	op, err := c.SetEntitlementsOp(ctx, required, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetNodeEndpoints gives the server node new Nebula and API endpoints (plan 31, question 172); the old ones stay in
// the configurations for the overlap. The next manifest has them (the voters sign; with an offline root, root).
// Critical.
func (c *Client) SetNodeEndpoints(ctx context.Context, nodeID string, endpoints, apiEndpoints []string,
	overlap time.Duration, root sign.Signer) (uint64, error) {
	op, err := c.SetNodeEndpointsOp(ctx, nodeID, endpoints, apiEndpoints, overlap, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetNodeEndpointsOp is the operation of SetNodeEndpoints with the next manifest, not submitted (the web GUI; root
// nil: the voters sign the manifest).
func (c *Client) SetNodeEndpointsOp(ctx context.Context, nodeID string, endpoints, apiEndpoints []string,
	overlap time.Duration, root sign.Signer) (proto.Message, error) {
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		for _, n := range next.GetNodes() {
			if n.GetId() == nodeID {
				n.Endpoints, n.ApiEndpoints = endpoints, apiEndpoints
				return nil
			}
		}
		return fmt.Errorf("admin: no server node %s in the manifest", nodeID)
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.SetNodeEndpoints{NodeId: nodeID, Endpoints: endpoints, ApiEndpoints: apiEndpoints,
		OverlapMs: overlap.Milliseconds(), Manifest: m}, nil
}

// CheckEndpointHosts refuses a host of a server node that is not a host name or an address (S-154; found by the VM
// test pkg-server, 2026-12-05): with a port or a URL, the descriptor of the network had an endpoint that no device
// could reach. An IPv6 address is given without brackets.
func CheckEndpointHosts(endpoints []string) error {
	for _, e := range endpoints {
		bad := e == "" || strings.ContainsAny(e, "/[]@ ")
		if !bad && strings.Contains(e, ":") {
			_, err := netip.ParseAddr(e)
			bad = err != nil
		}
		if bad {
			return fmt.Errorf("-endpoint %q: give a host name or an address, without a port or a scheme (the ports are "+
				"-nebula-port and -api-port)", e)
		}
	}
	return nil
}

// EndpointsOfHosts returns the Nebula and API endpoints of the server node for new hosts (names or addresses), with
// the ports of its current endpoints (0: the port of the first current endpoint).
func (c *Client) EndpointsOfHosts(ctx context.Context, nodeID string, hosts []string, nebulaPort, apiPort int) (
	endpoints, apiEndpoints []string, err error) {
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() != nodeID {
			continue
		}
		if nebulaPort == 0 && len(n.GetEndpoints()) > 0 {
			_, p, _ := net.SplitHostPort(n.GetEndpoints()[0])
			nebulaPort, _ = strconv.Atoi(p)
		}
		if apiPort == 0 && len(n.GetApiEndpoints()) > 0 {
			if u, err := url.Parse(n.GetApiEndpoints()[0]); err == nil {
				apiPort, _ = strconv.Atoi(u.Port())
			}
		}
		if nebulaPort == 0 || apiPort == 0 {
			return nil, nil, errors.New("admin: give the ports (-nebula-port, -api-port)")
		}
		for _, h := range hosts {
			endpoints = append(endpoints, net.JoinHostPort(h, strconv.Itoa(nebulaPort)))
			apiEndpoints = append(apiEndpoints, "https://"+net.JoinHostPort(h, strconv.Itoa(apiPort)))
		}
		return endpoints, apiEndpoints, nil
	}
	return nil, nil, fmt.Errorf("admin: no server node %s in the manifest", nodeID)
}

// SetRoot sets the offline root of the network to pub (ADR-0044, F10): a rotation (oldRoot signs), or the first
// root of a network without one (the voters sign after the approvals). newRoot must sign too. Critical.
func (c *Client) SetRoot(ctx context.Context, pub ed25519.PublicKey, oldRoot, newRoot sign.Signer) (uint64, error) {
	if newRoot == nil || !bytes.Equal(newRoot.Public().Key, pub) {
		return 0, errors.New("admin: the new root must sign the manifest with the key of -new-root-pub")
	}
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return 0, err
	}
	cur := chain.Current()
	switch {
	case bytes.Equal(cur.GetRootPubkey(), pub):
		return 0, errors.New("admin: the network has this root already")
	case len(cur.GetRootPubkey()) > 0 && oldRoot == nil:
		return 0, errors.New("admin: the current offline root must sign the rotation (-root-key or -root-detached)")
	case len(cur.GetRootPubkey()) == 0 && oldRoot != nil:
		return 0, errors.New("admin: the network has no offline root yet: only the new root signs")
	}
	next := proto.Clone(cur).(*signv1.Manifest)
	next.RootPubkey = pub
	body, err := chain.Next(next)
	if err != nil {
		return 0, err
	}
	signers := []sign.Signer{newRoot}
	if oldRoot != nil {
		signers = []sign.Signer{oldRoot, newRoot}
	}
	m, err := sign.Sign(sign.PurposeManifest, body, signers...)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, &raftv1.SetRoot{RootPubkey: pub, Manifest: m})
}

// RemoveNodeOp makes the operation of RemoveNode (the web GUI shows its review first): it removes the server node name
// (plans/23): the next manifest is without it and has its CA in removed_ca_fingerprints. The devices with a certificate
// of that CA renew at another node.
func (c *Client) RemoveNodeOp(ctx context.Context, name string, root sign.Signer) (proto.Message, error) {
	var id string
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		n, err := nodeByName(next, name)
		if err != nil {
			return err
		}
		id = n.GetId()
		// Both CAs during a rotation (ADR-0047), in the order of their fingerprints, as the state machine.
		var fps [][]byte
		for _, pem := range manifest.NodeCAs(n) {
			ca, _, err := cert.UnmarshalCertificateFromPEM(pem)
			if err != nil {
				return fmt.Errorf("admin: CA of node %s: %w", name, err)
			}
			fp, err := ca.Fingerprint()
			if err != nil {
				return err
			}
			raw, err := hex.DecodeString(fp)
			if err != nil {
				return err
			}
			fps = append(fps, raw)
		}
		slices.SortFunc(fps, bytes.Compare)
		next.Nodes = slices.DeleteFunc(next.Nodes, func(x *signv1.ManifestNode) bool { return x.GetId() == id })
		next.RemovedCaFingerprints = append(next.RemovedCaFingerprints, fps...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.RemoveNode{NodeId: id, Manifest: m}, nil
}

// RemoveNode is RemoveNodeOp, submitted (it waits up to one minute for the signatures of the voters).
func (c *Client) RemoveNode(ctx context.Context, name string, root sign.Signer) (uint64, error) {
	op, err := c.RemoveNodeOp(ctx, name, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// SetNodeCredentialsOp makes the operation that sets the setting "credentials" of the server node name (plans/07;
// critical): SetNodeCredentials, or SetCredentialNodes with the next manifest when the manifest has the credential
// nodes (S-10, ADR-0058; the voters sign it, and with an offline root also root). When a node loses the setting, a
// credential node makes a new credential key.
func (c *Client) SetNodeCredentialsOp(ctx context.Context, name string, on bool, root sign.Signer) (proto.Message, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(nodes.GetNodes(), func(n *apiv1.ServerNode) bool { return n.GetName() == name })
	if i < 0 {
		return nil, fmt.Errorf("admin: no server node %q", name)
	}
	id := nodes.GetNodes()[i].GetId()
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return nil, err
	}
	if !chain.Current().GetCredentialRoles() {
		return &raftv1.SetNodeCredentials{NodeId: id, Credentials: on}, nil
	}
	var ids []string
	for _, n := range chain.Current().GetNodes() {
		if n.GetCredential() && n.GetId() != id {
			ids = append(ids, n.GetId())
		}
	}
	if on {
		ids = append(ids, id)
	}
	return c.credentialNodesOp(ctx, ids, root)
}

// SetNodeCredentials is SetNodeCredentialsOp, submitted (with a manifest, it waits up to one minute for the
// signatures of the voters).
func (c *Client) SetNodeCredentials(ctx context.Context, name string, on bool, root sign.Signer) (uint64, error) {
	op, err := c.SetNodeCredentialsOp(ctx, name, on, root)
	if err != nil {
		return 0, err
	}
	return c.submitNodeOp(ctx, op)
}

// CredentialRolesOp makes the operation that writes the credential nodes of the state into the manifest (S-10,
// release 0.26, ADR-0058): after it, the edge accepts only these nodes. One time after the update of all nodes.
func (c *Client) CredentialRolesOp(ctx context.Context, root sign.Signer) (proto.Message, []string, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return nil, nil, err
	}
	var ids, names []string
	for _, n := range nodes.GetNodes() {
		if n.GetCredentials() {
			ids, names = append(ids, n.GetId()), append(names, n.GetName())
		}
	}
	op, err := c.credentialNodesOp(ctx, ids, root)
	return op, names, err
}

func (c *Client) credentialNodesOp(ctx context.Context, ids []string, root sign.Signer) (proto.Message, error) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		same := next.GetCredentialRoles()
		for _, n := range next.GetNodes() {
			same = same && n.GetCredential() == want[n.GetId()]
			n.Credential = want[n.GetId()]
		}
		if same {
			return errors.New("admin: the manifest has these credential nodes already")
		}
		next.CredentialRoles = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &raftv1.SetCredentialNodes{NodeIds: ids, Manifest: m}, nil
}

// SetVoterSettings sets the voter management (questions 96, 98): management manual or automatic, target 3 or 5.
// An empty management or a zero target keeps the current value.
func (c *Client) SetVoterSettings(ctx context.Context, management string, target uint32) (uint64, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return 0, err
	}
	if management == "" {
		management = nodes.GetVoterManagement()
	}
	if target == 0 {
		target = nodes.GetVoterTarget()
	}
	return c.Submit(ctx, Op(&raftv1.SetVoterSettings{Management: management, Target: target}))
}

// ApplyRecommendation promotes the non-voter of the recommendation of the automatic voter management (question
// 98): a normal critical change set (SetNodeRole).
func (c *Client) ApplyRecommendation(ctx context.Context, root sign.Signer) (uint64, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return 0, err
	}
	r := nodes.GetRecommendation()
	if r == nil {
		return 0, errors.New("admin: there is no recommendation")
	}
	return c.SetNodeRole(ctx, r.GetPromote(), "voter", root)
}

// SetReplicaStaleness sets max_replica_staleness (plans/08 G3): "budget" (the outage budget of the profile),
// "off", or a duration of at least one hour.
func (c *Client) SetReplicaStaleness(ctx context.Context, value string) (uint64, error) {
	op, err := ReplicaStalenessOp(value)
	if err != nil {
		return 0, err
	}
	return c.Submit(ctx, Op(op))
}

// ReplicaStalenessOp is the operation of max_replica_staleness: budget (the outage budget of the profile), off, or a
// duration of at least 1h (admin node settings -max-staleness; also MCP, plan 55 §7).
func ReplicaStalenessOp(value string) (*raftv1.SetReplicaStaleness, error) {
	var ms int64
	switch value {
	case "budget":
	case "off":
		ms = -1
	default:
		d, err := time.ParseDuration(value)
		if err != nil || d < time.Hour {
			return nil, fmt.Errorf("admin: max staleness %q: budget, off, or a duration of at least 1h", value)
		}
		ms = d.Milliseconds()
	}
	return &raftv1.SetReplicaStaleness{MaxStalenessMs: ms}, nil
}

func manifestRole(role string) (signv1.ManifestNode_Role, error) {
	switch role {
	case "voter":
		return signv1.ManifestNode_ROLE_VOTER, nil
	case "nonvoter":
		return signv1.ManifestNode_ROLE_NONVOTER, nil
	}
	return 0, fmt.Errorf("admin: role %q (voter or nonvoter)", role)
}

func nodeByName(m *signv1.Manifest, name string) (*signv1.ManifestNode, error) {
	for _, n := range m.GetNodes() {
		if n.GetName() == name {
			return n, nil
		}
	}
	return nil, fmt.Errorf("admin: no server node %q", name)
}

// NetworkRoot returns the offline root of the network (nil: none), from the verified manifest chain (the detached
// signer of the root, ADR-0044).
func (c *Client) NetworkRoot(ctx context.Context) (ed25519.PublicKey, error) {
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return nil, err
	}
	if r := chain.Current().GetRootPubkey(); len(r) == ed25519.PublicKeySize {
		return ed25519.PublicKey(r), nil
	}
	return nil, nil
}

// ManifestSwitches returns the switches of the current manifest, from the verified chain: the agreement of a second
// node on the configurations (ADR-0043) and the requirement of the entitlements (ADR-0052). The web GUI shows them
// next to their buttons.
func (c *Client) ManifestSwitches(ctx context.Context) (agreement, entitlements bool, err error) {
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return false, false, err
	}
	m := chain.Current()
	return !m.GetConfigAgreementOff(), m.GetEntitlementsRequired(), nil
}

// manifestChain returns the manifest chain of the network, verified from version 1.
func (c *Client) manifestChain(ctx context.Context) (*manifest.Chain, error) {
	var ms []*signv1.Signed
	if err := c.call(ctx, func(h *http.Client, base string) error {
		resp, err := apiv1connect.NewEnrollServiceClient(h, base).GetNetworkManifests(ctx,
			connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		if err == nil {
			ms = resp.Msg.GetManifests()
		}
		return err
	}); err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, errors.New("admin: no manifest")
	}
	chain, err := manifest.New(ms[0], manifest.Fingerprint(ms[0]))
	if err != nil {
		return nil, err
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// nextManifest returns the manifest after the current one, with the change edit: signed by the offline root
// (necessary when the network has one), else without a signature (the voters sign it after the approvals).
func (c *Client) nextManifest(ctx context.Context, root sign.Signer, edit func(*signv1.Manifest) error) (*signv1.Signed, error) {
	chain, body, err := c.nextBody(ctx, edit)
	if err != nil {
		return nil, err
	}
	switch {
	case len(chain.Current().GetRootPubkey()) > 0 && root == nil:
		return nil, errors.New("admin: the network has an offline root: give its key (-root-key) to sign the cluster manifest")
	case root != nil:
		return sign.Sign(sign.PurposeManifest, body, root)
	}
	return &signv1.Signed{Body: body}, nil // the voters sign it after the approvals (plans/23)
}

// RotateKeys asks the server node name for new keys (operation 45; F11c, ADR-0048). With an offline root and
// proposed keys that wait, it signs them with the root instead (operation 46, with a new NodeCert). It reports
// whether it signed.
func (c *Client) RotateKeys(ctx context.Context, name string, root sign.Signer) (uint64, bool, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return 0, false, err
	}
	var node *apiv1.ServerNode
	for _, n := range nodes.GetNodes() {
		if n.GetName() == name {
			node = n
		}
	}
	if node == nil {
		return 0, false, fmt.Errorf("admin: no server node %s", name)
	}
	if !nodes.GetOfflineRoot() || node.GetProposedKeys() == nil {
		rev, err := c.Submit(ctx, Op(&raftv1.RequestNodeKeys{NodeId: node.GetId()}))
		return rev, false, err
	}
	if root == nil {
		return 0, false, errors.New("admin: the new keys wait for the signature of the offline root: give its key (-root-key)")
	}
	k := &signv1.NodeKeys{}
	if err := proto.Unmarshal(node.GetProposedKeys().GetBody(), k); err != nil {
		return 0, false, err
	}
	fp, err := hex.DecodeString(nodes.GetFingerprint())
	if err != nil {
		return 0, false, err
	}
	_, body, err := c.nextBody(ctx, func(next *signv1.Manifest) error {
		manifest.KeysEdit(node.GetId(), k.GetApiPubkey(), k.GetTlsSpkiHash(), k.GetVotePubkey())(next)
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	// The manifest and the NodeCert in one batch: a detached root needs one request (ADR-0044).
	ncBody, err := joindesc.NodeCertBody(node.GetId(), k.GetApiPubkey(), fp, time.UnixMilli(node.GetCaNotAfterMs()))
	if err != nil {
		return 0, false, err
	}
	signed, err := sign.SignBodies(root, []sign.Purpose{sign.PurposeManifest, sign.PurposeNodeCert}, [][]byte{body, ncBody})
	if err != nil {
		return 0, false, err
	}
	rev, err := c.Submit(ctx, Op(&raftv1.ApproveNodeKeys{NodeId: node.GetId(), Manifest: signed[0], NodeCert: signed[1]}))
	return rev, true, err
}

// RotateCA signs the proposed new CA of the server node name with the offline root (ADR-0047; operation 44
// ApproveCARotation). Without an offline root, the voters sign it automatically.
func (c *Client) RotateCA(ctx context.Context, name string, root sign.Signer) (uint64, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return 0, err
	}
	if !nodes.GetOfflineRoot() {
		return 0, errors.New("admin: the network has no offline root: the voters sign a new CA automatically")
	}
	var id string
	var proposed []byte
	for _, n := range nodes.GetNodes() {
		if n.GetName() == name {
			id, proposed = n.GetId(), n.GetProposedCa()
		}
	}
	switch {
	case id == "":
		return 0, fmt.Errorf("admin: no server node %s", name)
	case len(proposed) == 0:
		return 0, fmt.Errorf("admin: the server node %s has no new CA that waits (node list)", name)
	}
	m, err := c.nextManifest(ctx, root, func(next *signv1.Manifest) error {
		manifest.RotationEdit(id, proposed)(next)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return c.Submit(ctx, Op(&raftv1.ApproveCARotation{NodeId: id, Manifest: m}))
}

// nextBody returns the chain and the body of the manifest after the current one with the edit (not signed).
func (c *Client) nextBody(ctx context.Context, edit func(*signv1.Manifest) error) (*manifest.Chain, []byte, error) {
	chain, err := c.manifestChain(ctx)
	if err != nil {
		return nil, nil, err
	}
	next := proto.Clone(chain.Current()).(*signv1.Manifest)
	if err := edit(next); err != nil {
		return nil, nil, err
	}
	body, err := chain.Next(next)
	return chain, body, err
}

// SubmitNodeOp is submitNodeOp for an operation that the caller made (for example CredentialRolesOp).
func (c *Client) SubmitNodeOp(ctx context.Context, op proto.Message) (uint64, error) {
	return c.submitNodeOp(ctx, op)
}

// submitNodeOp submits a change set with one node operation, and waits up to one minute for the signatures of the
// voters (SigningError after that).
func (c *Client) submitNodeOp(ctx context.Context, op proto.Message) (uint64, error) {
	rev, err := c.Submit(ctx, Op(op))
	var se *SigningError
	if !errors.As(err, &se) {
		return rev, err
	}
	return c.waitApplied(ctx, se, time.Minute)
}

// waitApplied waits until the voter nodes signed the manifest of the change set and it is applied. After the time
// limit, it returns the SigningError: the change set continues to wait.
func (c *Client) waitApplied(ctx context.Context, se *SigningError, limit time.Duration) (uint64, error) {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(time.Second):
		}
		g, err := c.ChangeSet(ctx, se.ID)
		if err != nil {
			return 0, err
		}
		switch g.GetState() {
		case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
			return g.GetRevision(), nil
		case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
			continue
		}
		return 0, fmt.Errorf("admin: change set %s is %s", se.ID,
			strings.ToLower(strings.TrimPrefix(g.GetState().String(), "CHANGE_SET_STATE_")))
	}
	return 0, se
}

// RevokeDeviceLocal revokes the device name on the node that answers, also without quorum (plans/07): the node
// blocks it at once and sends the signed statement to the cluster when quorum returns. It needs a step-up. It
// reports whether the cluster has the revocation already.
func (c *Client) RevokeDeviceLocal(ctx context.Context, name string) (bool, error) {
	d, err := c.Device(ctx, name)
	if err != nil {
		return false, err
	}
	return c.revokeLocal(ctx, d.GetId())
}

// RevokeWireGuardPeerLocal revokes a WireGuard peer on the node that answers, also without quorum (S-412): the bridges
// of the hosts that get their configuration from this node leave the peer out. The revocation stays on this node
// until an admin revokes the peer in the cluster (`magrathea wireguard revoke`); committed is false.
func (c *Client) RevokeWireGuardPeerLocal(ctx context.Context, peerID string) (bool, error) {
	return c.revokeLocal(ctx, peerID)
}

// revokeLocal signs the local revocation of a device or of a peer and sends it to the node that answers.
func (c *Client) revokeLocal(ctx context.Context, id string) (bool, error) {
	user, err := c.User(ctx)
	if err != nil {
		return false, err
	}
	signed, err := c.dev.Sign(ctx, sign.PurposeRevokeLocal, &raftv1.LocalRevocation{Version: 1, DeviceId: id,
		UserId: user, TimeMs: c.Now().UnixMilli()}, c.Session)
	if err != nil {
		return false, err
	}
	var committed bool
	err = c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.RevokeDeviceLocal(ctx, connect.NewRequest(&apiv1.RevokeDeviceLocalRequest{Revocation: signed}))
		if err == nil {
			committed = resp.Msg.GetCommitted()
		}
		return err
	})
	return committed, err
}

// Rollout returns the staged rollout (plans/08 G7).
func (c *Client) Rollout(ctx context.Context) (*apiv1.GetRolloutResponse, error) {
	var out *apiv1.GetRolloutResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.GetRollout(ctx, connect.NewRequest(&apiv1.GetRolloutRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// ContinueRollout sends a halted staged rollout to all hosts.
func (c *Client) ContinueRollout(ctx context.Context) (uint64, error) {
	r, err := c.Rollout(ctx)
	if err != nil {
		return 0, err
	}
	if r.GetState() != "halted" {
		return 0, fmt.Errorf("admin: no halted rollout (state %q)", r.GetState())
	}
	return c.Submit(ctx, Op(&raftv1.ContinueRollout{StartIndex: r.GetStartIndex()}))
}
