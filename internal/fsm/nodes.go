package fsm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

// addNode adds a server node (plans/23, question 95): the request of the new node (signed by its key) and the next
// cluster manifest with it, signed by the offline root or a majority of the voters (the same rules as the agents).
func (c *changeSet) addNode(ctx context.Context, o *raftv1.AddNode) error {
	if err := c.require(rolesAdmin, "AddNode"); err != nil {
		return err
	}
	req := &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(o.GetRequest().GetBody(), req); err != nil {
		return reject("malformed node request")
	}
	if len(req.GetApiPubkey()) != 32 || len(req.GetTlsSpkiHash()) != 32 || len(req.GetCredentialSharePubkey()) != 32 {
		return reject("node request: key sizes")
	}
	if err := sign.VerifyAll(sign.PurposeNodeJoin, o.GetRequest(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: req.GetApiPubkey()}); err != nil {
		return reject("node request: signature of the new node key: %v", err)
	}
	switch {
	case !ids.Valid(ids.Node, req.GetNodeId()):
		return reject("node ID %q invalid", req.GetNodeId())
	case !validName(req.GetName()):
		return reject("node name %q is not a DNS label", req.GetName())
	case o.GetRole() != "voter" && o.GetRole() != "nonvoter":
		return reject("node role %q (voter or nonvoter)", o.GetRole())
	case len(req.GetEndpoints()) == 0 || len(req.GetApiEndpoints()) == 0:
		return reject("node request: no endpoints")
	}
	if v := req.GetVotePubkey(); len(v) > 0 {
		if len(v) != 32 || bytes.Equal(v, req.GetApiPubkey()) {
			return reject("node request: the vote key")
		}
	}
	for _, e := range req.GetEndpoints() {
		if err := checkText("endpoint", e, 255); err != nil {
			return err
		}
	}
	for _, e := range req.GetApiEndpoints() {
		u, err := url.Parse(e)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || len(e) > 255 {
			return reject("API endpoint %q (https://host:port)", e)
		}
	}
	if taken, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? OR (network_id = ? AND name = ? AND state = 'active')`,
		req.GetNodeId(), c.net.id, req.GetName()); err != nil {
		return err
	} else if taken {
		return reject("node %s or name %q exists", req.GetNodeId(), req.GetName())
	}
	open, err := loginNamesOpen(ctx, c.apply)
	if err != nil {
		return err
	}
	if err := hostNameFree(ctx, c.tx, c.net.id, nameNode, req.GetName(), "", open); err != nil {
		return err
	}
	ca, caFP, err := parseNodeCA(req.GetCaCertificate(), c.now)
	if err != nil {
		return err
	}
	if used, err := c.exists(ctx, `SELECT 1 FROM node_cas WHERE fingerprint = ?`, caFP); err != nil {
		return err
	} else if used {
		return reject("the CA of the node is in use")
	}

	// The next manifest: the current manifest with the new node.
	role := signv1.ManifestNode_ROLE_VOTER
	if o.GetRole() == "nonvoter" {
		role = signv1.ManifestNode_ROLE_NONVOTER
	}
	if err := c.nextManifest(ctx, o.GetManifest(), "the current manifest with the new node", func(m *signv1.Manifest) {
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: req.GetNodeId(), Name: req.GetName(), Role: role,
			ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(), CaCertificate: req.GetCaCertificate(),
			Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints(), VotePubkey: req.GetVotePubkey(),
			// S-10: a voter is a credential node (below); the manifest says it when it has the credential nodes.
			Credential: role == signv1.ManifestNode_ROLE_VOTER && m.GetCredentialRoles()})
	}); err != nil {
		return err
	}

	credentials := 0
	if o.GetRole() == "voter" {
		credentials = 1
	}

	return insertNode(ctx, c.apply, c.net, req, o.GetRole(), credentials, caFP, ca.NotAfter().UnixMilli(), c.now)
}

// insertNode writes the rows of a new server node: the node with the smallest free host number (1 to 15; devices
// start at 16), its addresses, its CA and its endpoints.
func insertNode(ctx context.Context, a *apply, net *network, req *signv1.NodeJoinRequest, role string, credentials int,
	caFP []byte, caNotAfter, now int64) error {
	host := uint32(0)
	for h := uint32(1); h < FirstDeviceHost; h++ {
		var used int
		if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM ip_allocations WHERE network_id = ? AND host_number = ?`,
			net.id, h).Scan(&used); err != nil {
			return err
		}
		if used == 0 {
			host = h
			break
		}
	}
	if host == 0 {
		return reject("no free node address (at most %d nodes)", FirstDeviceHost-1)
	}
	p4, err := parseCIDR4(net.cidr4)
	if err != nil {
		return err
	}
	p6, err := parseCIDR6(net.cidr6)
	if err != nil {
		return err
	}
	ip4, ip6, err := hostAddrs(p4, p6, host)
	if err != nil {
		return err
	}
	stmts := []stmt{
		// A voter is a credential node by default (plans/07); it gets the credential key from a credential node.
		{`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state, created_ms, credential_share_pubkey, strict_outbound)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 0)`, []any{req.GetNodeId(), net.id, req.GetName(),
			role, ip4.String(), ip6.String(), req.GetApiPubkey(), req.GetTlsSpkiHash(), credentials, now,
			req.GetCredentialSharePubkey()}},
		{`INSERT INTO ip_allocations VALUES (?, ?, NULL, ?, NULL)`, []any{net.id, host, req.GetNodeId()}},
		{`INSERT INTO node_cas (fingerprint, network_id, node_id, certificate, not_after_ms, state)
			VALUES (?, ?, ?, ?, ?, 'active')`, []any{caFP, net.id, req.GetNodeId(), req.GetCaCertificate(), caNotAfter}},
	}
	for _, e := range req.GetEndpoints() {
		stmts = append(stmts, stmt{`INSERT INTO node_endpoints (node_id, endpoint) VALUES (?, ?)`, []any{req.GetNodeId(), e}})
	}
	for _, st := range stmts {
		if _, err := a.tx.ExecContext(ctx, st.q, st.args...); err != nil {
			return err
		}
	}
	return nil
}

// nextManifest checks the manifest of a manifest operation (plans/23): the next version of the chain of the
// state, equal to the current manifest with the change edit. It stores it when it is signed by the offline root or
// by a majority of the voters: the signatures in the operation and the signatures of the voters in the state
// (SignManifest). Without an offline root and without enough signatures, the change set waits as approved
// (c.signing); with an offline root, the root must have signed it.
func (c *changeSet) nextManifest(ctx context.Context, op *signv1.Signed, what string, edit func(*signv1.Manifest)) error {
	if c.manifestOps++; c.manifestOps > 1 {
		return reject("a change set can change the cluster manifest only once")
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	prev := chain.Current()
	next, err := chain.CheckNext(op)
	if err != nil {
		return reject("the manifest: %v", err)
	}
	want := proto.Clone(prev).(*signv1.Manifest)
	edit(want)
	// Each field of the content: a manifest operation changes only what its edit changes (also the switch of the
	// agreement, ADR-0043, and of the entitlements, ADR-0052: behind its gate, an older node does not compare it).
	content := func(m *signv1.Manifest, entitlements, credentialRoles bool) *signv1.Manifest {
		c := &signv1.Manifest{RootPubkey: m.GetRootPubkey(), Nodes: m.GetNodes(),
			RemovedCaFingerprints: m.GetRemovedCaFingerprints(), ConfigAgreementOff: m.GetConfigAgreementOff()}
		if entitlements {
			c.EntitlementsRequired = m.GetEntitlementsRequired()
		}
		if credentialRoles { // S-10: behind the gate of SetCredentialNodes
			c.CredentialRoles = m.GetCredentialRoles()
		}
		return c
	}
	withEntitlements, err := gateOpen(ctx, c.apply, featureEntitlements)
	if err != nil {
		return err
	}
	withRoles, err := credentialRolesGate(ctx, c.apply)
	if err != nil {
		return err
	}
	if !proto.Equal(content(next, withEntitlements, withRoles), content(want, withEntitlements, withRoles)) {
		return reject("the manifest is not %s", what)
	}
	signed := &signv1.Signed{Body: op.GetBody(), Signatures: append([]*signv1.Signature{}, op.GetSignatures()...)}
	stored, err := manifestSignatures(ctx, c.apply, c.id)
	if err != nil {
		return err
	}
	signed.Signatures = append(signed.Signatures, stored...)
	if err := chain.Append(signed); err != nil {
		if len(prev.GetRootPubkey()) == 0 && errors.Is(err, sign.ErrMissingSignatures) {
			c.signing = true
			return nil
		}
		return reject("the manifest: %v", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(signed.GetBody())
	return c.exec(ctx, `INSERT INTO manifests VALUES (?, ?, ?, ?)`, c.net.id, next.GetVersion(), raw, bodyHash[:])
}

// manifestSignatures returns the signatures of the voters for the manifest of the change set id (SignManifest):
// of the node key, and of the vote key (ADR-0048).
func manifestSignatures(ctx context.Context, a *apply, id string) ([]*signv1.Signature, error) {
	return storedSignatures(ctx, a, `SELECT signature, vote_signature FROM manifest_signatures WHERE change_set_id = ?
		ORDER BY node_id`, id)
}

// storedSignatures returns the signatures of the rows of q (the signature and the vote signature, or NULL).
func storedSignatures(ctx context.Context, a *apply, q string, args ...any) ([]*signv1.Signature, error) {
	rows, err := a.tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*signv1.Signature
	for rows.Next() {
		var raw, vote []byte
		if err := rows.Scan(&raw, &vote); err != nil {
			return nil, err
		}
		for _, b := range [][]byte{raw, vote} {
			if b == nil {
				continue
			}
			s := &signv1.Signature{}
			if err := proto.Unmarshal(b, s); err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// voteSignature checks the signature of the vote key voteKey over body (ADR-0048) and returns it for the state;
// nil for a voter without a vote key.
func voteSignature(body, voteKey []byte, s *signv1.Signature) ([]byte, error) {
	if len(voteKey) == 0 {
		return nil, nil
	}
	if err := sign.VerifyAll(sign.PurposeManifest, &signv1.Signed{Body: body, Signatures: []*signv1.Signature{s}},
		sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: voteKey}); err != nil {
		return nil, reject("the vote signature: %v", err)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(s)
}

// ManifestOf returns the manifest of a manifest operation (nil for other operations): the voters sign it
// (plans/23).
func ManifestOf(op *raftv1.Operation) *signv1.Signed {
	switch o := op.GetOp().(type) {
	case *raftv1.Operation_AddNode:
		return o.AddNode.GetManifest()
	case *raftv1.Operation_SetNodeRole:
		return o.SetNodeRole.GetManifest()
	case *raftv1.Operation_RemoveNode:
		return o.RemoveNode.GetManifest()
	case *raftv1.Operation_SetConfigAgreement:
		return o.SetConfigAgreement.GetManifest()
	case *raftv1.Operation_SetEntitlements:
		return o.SetEntitlements.GetManifest()
	case *raftv1.Operation_SetCredentialNodes:
		return o.SetCredentialNodes.GetManifest()
	case *raftv1.Operation_SetRoot:
		return o.SetRoot.GetManifest()
	case *raftv1.Operation_SetNodeEndpoints:
		return o.SetNodeEndpoints.GetManifest()
	}
	return nil
}

// setRoot sets the offline root (ADR-0044, F10): a rotation, or the first root of a network without one. The
// manifest chain checks the signatures: the old root (or the voters) and the new root.
func (c *changeSet) setRoot(ctx context.Context, o *raftv1.SetRoot) error {
	if err := c.require(rolesRBAC, "SetRoot"); err != nil { // an owner: the root is the trust anchor
		return err
	}
	if len(o.GetRootPubkey()) != ed25519.PublicKeySize {
		return reject("the root key has %d bytes (Ed25519: 32)", len(o.GetRootPubkey()))
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	if bytes.Equal(chain.Current().GetRootPubkey(), o.GetRootPubkey()) {
		return reject("the network has this root already")
	}
	return c.nextManifest(ctx, o.GetManifest(), "the current manifest with the new root",
		func(m *signv1.Manifest) { m.RootPubkey = o.GetRootPubkey() })
}

// setConfigAgreement turns the agreement of a second node on the configuration of the agents on or off
// (ADR-0043, question 148): the next manifest has the switch, so that the agents get it signed.
func (c *changeSet) setConfigAgreement(ctx context.Context, o *raftv1.SetConfigAgreement) error {
	if err := c.require(rolesAdmin, "SetConfigAgreement"); err != nil {
		return err
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	if chain.Current().GetConfigAgreementOff() != o.GetEnabled() {
		return reject("the agreement of a second node is %s already", map[bool]string{true: "on", false: "off"}[o.GetEnabled()])
	}
	return c.nextManifest(ctx, o.GetManifest(), "the current manifest with the switch of the agreement",
		func(m *signv1.Manifest) { m.ConfigAgreementOff = !o.GetEnabled() })
}

// setEntitlements turns the requirement of the entitlements in the signers on or off (ADR-0052, question 179): the
// next manifest has the switch, so that each signer gets it signed (it does not trust its server).
func (c *changeSet) setEntitlements(ctx context.Context, o *raftv1.SetEntitlements) error {
	if err := c.require(rolesAdmin, "SetEntitlements"); err != nil {
		return err
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	if chain.Current().GetEntitlementsRequired() == o.GetRequired() {
		return reject("the requirement of the entitlements is %s already", map[bool]string{true: "on", false: "off"}[o.GetRequired()])
	}
	return c.nextManifest(ctx, o.GetManifest(), "the current manifest with the switch of the entitlements",
		func(m *signv1.Manifest) { m.EntitlementsRequired = o.GetRequired() })
}

// loadChain returns the manifest chain of the state, verified from version 1 (the fingerprint of the network).
func loadChain(ctx context.Context, a *apply, networkID string) (*manifest.Chain, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT signed FROM manifests WHERE network_id = ? ORDER BY version`, networkID)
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var chain *manifest.Chain
	for i, raw := range raws {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			return nil, err
		}
		if i == 0 {
			// Version 1 of the state is the trust anchor (InitNetwork checked it against the fingerprint); the preview
			// has no configuration.
			if chain, err = manifest.New(s, manifest.Fingerprint(s)); err != nil {
				return nil, err
			}
			continue
		}
		if err := chain.Append(s); err != nil {
			return nil, err
		}
	}
	if chain == nil {
		return nil, reject("no manifest")
	}
	return chain, nil
}

// applySignManifest records the signature of a voter for the manifest of an approved change set (plans/23). When
// a majority of the voters of the current manifest signed it, the change set is applied with its recorded
// approvals. A voter signs only a change set in the state "approved": the approvals came first.
func applySignManifest(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.SignManifest{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed SignManifest")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	var state string
	var signedRaw []byte
	err = a.tx.QueryRowContext(ctx, `SELECT state, signed FROM change_sets WHERE id = ? AND network_id = ?`,
		p.GetChangeSetId(), net.id).Scan(&state, &signedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("no change set %s", p.GetChangeSetId())
	}
	if err != nil {
		return err
	}
	if state != "approved" {
		return reject("change set %s is %s, not approved", p.GetChangeSetId(), state)
	}
	signedCS := &signv1.Signed{}
	if err := proto.Unmarshal(signedRaw, signedCS); err != nil {
		return err
	}
	// Expiry and base revision at this time, as for an approval.
	in, err := verifyChangeSet(ctx, a, net, signedCS, now, cs(signedCS).GetAuthorUserId())
	if err != nil {
		return err
	}
	var body []byte
	for _, op := range in.cs.GetOperations() {
		if m := ManifestOf(op); m != nil {
			body = m.GetBody()
		}
	}
	if body == nil {
		return reject("change set %s has no manifest", p.GetChangeSetId())
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	var key, voteKey []byte
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == a.env.GetSigner() && n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			key, voteKey = n.GetApiPubkey(), n.GetVotePubkey()
		}
	}
	if key == nil {
		return reject("node %s is not a voter of the current manifest", a.env.GetSigner())
	}
	if err := sign.VerifyAll(sign.PurposeManifest, &signv1.Signed{Body: body, Signatures: []*signv1.Signature{p.GetSignature()}},
		sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}); err != nil {
		return reject("manifest signature: %v", err)
	}
	voteRaw, err := voteSignature(body, voteKey, p.GetVoteSignature())
	if err != nil {
		return err
	}
	if taken, err := (&changeSet{apply: a}).exists(ctx, `SELECT 1 FROM manifest_signatures WHERE change_set_id = ? AND node_id = ?`,
		p.GetChangeSetId(), a.env.GetSigner()); err != nil {
		return err
	} else if taken {
		return reject("node %s signed the manifest of change set %s already", a.env.GetSigner(), p.GetChangeSetId())
	}
	sigRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetSignature())
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO manifest_signatures (change_set_id, node_id, signature, vote_signature)
		VALUES (?, ?, ?, ?)`, p.GetChangeSetId(), a.env.GetSigner(), sigRaw, voteRaw); err != nil {
		return err
	}
	// Apply the change set when the signatures are sufficient now.
	recorded, err := recordedApprovals(ctx, a, in, p.GetChangeSetId())
	if err != nil {
		return err
	}
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.ApplyChangeSet{ChangeSet: signedCS,
		Approvals: recorded.signed, TimeMs: now})
	if err != nil {
		return err
	}
	_, _, err = settle(ctx, a, in, recorded.approvals, nil, now, content, false, func(*Review) error {
		_, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'applied' WHERE id = ?`, p.GetChangeSetId())
		return err
	})
	return err
}

// activeNode returns the name and the role of an active server node.
func (c *changeSet) activeNode(ctx context.Context, id string) (name, role string, err error) {
	err = c.tx.QueryRowContext(ctx, `SELECT name, role FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		id, c.net.id).Scan(&name, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", reject("no active server node %s", id)
	}
	return name, role, err
}

// setNodeRole promotes or demotes a server node (plans/23, question 96): the next manifest has the new role. The
// leader then changes the Raft membership.
func (c *changeSet) setNodeRole(ctx context.Context, o *raftv1.SetNodeRole) error {
	if err := c.require(rolesAdmin, "SetNodeRole"); err != nil {
		return err
	}
	name, role, err := c.activeNode(ctx, o.GetNodeId())
	if err != nil {
		return err
	}
	r, ok := map[string]signv1.ManifestNode_Role{"voter": signv1.ManifestNode_ROLE_VOTER,
		"nonvoter": signv1.ManifestNode_ROLE_NONVOTER}[o.GetRole()]
	switch {
	case !ok:
		return reject("node role %q (voter or nonvoter)", o.GetRole())
	case o.GetRole() == role:
		return reject("node %s is a %s already", name, role)
	}
	if err := c.nextManifest(ctx, o.GetManifest(), "the current manifest with the new role", func(m *signv1.Manifest) {
		for _, n := range m.GetNodes() {
			if n.GetId() == o.GetNodeId() {
				n.Role = r
			}
		}
	}); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM voter_recommendations WHERE network_id = ?`, c.net.id); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE nodes SET role = ? WHERE id = ?`, o.GetRole(), o.GetNodeId())
}

// removeNode removes a server node (plans/23, plans/02): the next manifest is without the node and has the
// fingerprints of its CAs in removed_ca_fingerprints. The leader then removes it from Raft. Its address stays
// allocated (certificates with it can still be valid).
func (c *changeSet) removeNode(ctx context.Context, o *raftv1.RemoveNode) error {
	if err := c.require(rolesAdmin, "RemoveNode"); err != nil {
		return err
	}
	if _, _, err := c.activeNode(ctx, o.GetNodeId()); err != nil {
		return err
	}
	if err := c.dropCredentials(ctx, o.GetNodeId()); err != nil {
		return err
	}
	rows, err := c.tx.QueryContext(ctx, `SELECT fingerprint FROM node_cas WHERE node_id = ? AND state != 'removed'
		ORDER BY fingerprint`, o.GetNodeId())
	if err != nil {
		return err
	}
	var fps [][]byte
	for rows.Next() {
		var fp []byte
		if err := rows.Scan(&fp); err != nil {
			rows.Close()
			return err
		}
		fps = append(fps, fp)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := c.nextManifest(ctx, o.GetManifest(), "the current manifest without the node", func(m *signv1.Manifest) {
		m.Nodes = slices.DeleteFunc(m.Nodes, func(n *signv1.ManifestNode) bool { return n.GetId() == o.GetNodeId() })
		m.RemovedCaFingerprints = append(m.RemovedCaFingerprints, fps...)
	}); err != nil {
		return err
	}
	for _, q := range []string{`UPDATE nodes SET state = 'removed' WHERE id = ?`,
		`UPDATE node_cas SET state = 'removed' WHERE node_id = ?`, `DELETE FROM credential_key_shares WHERE node_id = ?`,
		`DELETE FROM voter_recommendations WHERE promote_node_id = ? OR voter_node_id = ?`,
		`DELETE FROM ip_leases WHERE node_id = ?`, `DELETE FROM ca_rotations WHERE node_id = ?`,
		`DELETE FROM key_rotations WHERE node_id = ?`} {
		if err := c.exec(ctx, q, nodeArgs(q, o.GetNodeId())...); err != nil {
			return err
		}
	}
	// S-691: no voter of a later manifest is this node, so its signatures on the entitlements never count again.
	if on, err := gateOpen(ctx, c.apply, FeatureFixes060); err != nil || !on {
		return err
	}
	return c.exec(ctx, `DELETE FROM entitlement_signatures WHERE node_id = ?`, o.GetNodeId())
}

// applyShareCredentialKey stores the credential key of the network for a credential node, sealed to its share key
// (plans/07, plans/23). The signer is an active credential node; the receiver is an active credential node with a
// share key. The FSM can not open the box: a wrong key only makes the receiver fail to use it.
func applyShareCredentialKey(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ShareCredentialKey{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ShareCredentialKey")
	}
	var signerCreds int
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&signerCreds); err != nil {
		return err
	}
	if signerCreds != 1 {
		return reject("node %s is not a credential node", a.env.GetSigner())
	}
	var creds int
	var sharePub []byte
	err = a.tx.QueryRowContext(ctx, `SELECT credentials, credential_share_pubkey FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		p.GetNodeId(), net.id).Scan(&creds, &sharePub)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("no active node %s", p.GetNodeId())
	case err != nil:
		return err
	case creds != 1 || len(sharePub) != 32:
		return reject("node %s is not a credential node with a share key", p.GetNodeId())
	case len(p.GetCredentialPubkey()) != 32 || len(p.GetSealedKey()) != 32+box.AnonymousOverhead:
		return reject("key sizes")
	}
	if err := checkStateKey(ctx, a, net.id, p.GetCredentialPubkey(), "the shared key"); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO credential_key_shares VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET
		credential_pubkey = excluded.credential_pubkey, sealed_key = excluded.sealed_key, shared_by = excluded.shared_by`,
		p.GetNodeId(), p.GetCredentialPubkey(), p.GetSealedKey(), a.env.GetSigner())
	return err
}

// dropCredentials takes the setting "credentials" from a node (plans/07): the share of the node is deleted, and the
// credential key is due for a new key (the node keeps the old one). The last credential node can not lose it.
func (c *changeSet) dropCredentials(ctx context.Context, id string) error {
	var creds int
	if err := c.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, id).Scan(&creds); err != nil {
		return err
	}
	if creds == 0 {
		return nil
	}
	if other, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE network_id = ? AND state = 'active' AND credentials = 1
		AND id != ?`, c.net.id, id); err != nil {
		return err
	} else if !other {
		return reject("node %s is the last credential node: make another node a credential node first", id)
	}
	for _, q := range []string{`UPDATE nodes SET credentials = 0 WHERE id = ?`,
		`DELETE FROM credential_key_shares WHERE node_id = ?`} {
		if err := c.exec(ctx, q, id); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE networks SET credential_rotation_due = 1 WHERE id = ?`, c.net.id)
}

// setNodeCredentials sets the setting "credentials" of a server node (plans/07; critical). A new credential node
// gets the key from a credential node (ShareCredentialKey); it needs a share key.
func (c *changeSet) setNodeCredentials(ctx context.Context, o *raftv1.SetNodeCredentials) error {
	if err := c.require(rolesAdmin, "SetNodeCredentials"); err != nil {
		return err
	}
	name, _, err := c.activeNode(ctx, o.GetNodeId())
	if err != nil {
		return err
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	if chain.Current().GetCredentialRoles() { // only after SetCredentialNodes: all nodes know it (S-10)
		return reject("the manifest has the credential nodes: change them with SetCredentialNodes (ADR-0058)")
	}
	var creds int
	var shareKey []byte
	if err := c.tx.QueryRowContext(ctx, `SELECT credentials, credential_share_pubkey FROM nodes WHERE id = ?`,
		o.GetNodeId()).Scan(&creds, &shareKey); err != nil {
		return err
	}
	switch {
	case o.GetCredentials() == (creds == 1):
		return reject("node %s has this setting already", name)
	case !o.GetCredentials():
		return c.dropCredentials(ctx, o.GetNodeId())
	case len(shareKey) != 32:
		return reject("node %s has no share key yet (a node reports it after its start)", name)
	}
	return c.exec(ctx, `UPDATE nodes SET credentials = 1 WHERE id = ?`, o.GetNodeId())
}

// maxCredentialRecord is the largest encrypted credential record of RotateCredentialKey.
const maxCredentialRecord = 64 << 10

// applyRotateCredentialKey replaces the credential key (plans/07) when it is due: each credential record encrypted
// to the new key, and a share of the new key for each credential node with a share key. Node-signed by a
// credential node. The FSM can not open the records; it checks that the sets are complete.
func applyRotateCredentialKey(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RotateCredentialKey{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RotateCredentialKey")
	}
	var due, signerCreds int
	if err := a.tx.QueryRowContext(ctx, `SELECT credential_rotation_due FROM networks WHERE id = ?`, net.id).Scan(&due); err != nil {
		return err
	}
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&signerCreds); err != nil {
		return err
	}
	switch {
	case due != 1:
		return reject("no new credential key is due")
	case signerCreds != 1:
		return reject("node %s is not a credential node", a.env.GetSigner())
	case len(p.GetNewPubkey()) != 32 || len(p.GetOldPubkey()) != 32:
		return reject("key sizes")
	}
	if err := checkStateKey(ctx, a, net.id, p.GetOldPubkey(), "the old key"); err != nil {
		return err
	}
	// The records: exactly the records of the state.
	ids, err := column(ctx, a.tx, `SELECT id FROM credentials ORDER BY id`)
	if err != nil {
		return err
	}
	got := map[string][]byte{}
	for _, r := range p.GetRecords() {
		if _, dup := got[r.GetId()]; dup || len(r.GetData()) == 0 || len(r.GetData()) > maxCredentialRecord {
			return reject("record %q: duplicate or size", r.GetId())
		}
		got[r.GetId()] = r.GetData()
	}
	if len(got) != len(ids) {
		return reject("%d records, the state has %d", len(got), len(ids))
	}
	for _, id := range ids {
		data, ok := got[id]
		if !ok {
			return reject("record %s is missing", id)
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE credentials SET data = ? WHERE id = ?`, data, id); err != nil {
			return err
		}
	}
	if err := resealOthers(ctx, a, net.id, p); err != nil {
		return err
	}
	if err := resealBackupSecrets(ctx, a, net.id, p.GetBackupSecrets()); err != nil { // plan 44 §3.1
		return err
	}
	// The shares: exactly the active credential nodes with a share key.
	receivers, err := column(ctx, a.tx, `SELECT id FROM nodes WHERE network_id = ? AND state = 'active' AND credentials = 1
		AND credential_share_pubkey IS NOT NULL ORDER BY id`, net.id)
	if err != nil {
		return err
	}
	shares := map[string]*raftv1.ShareCredentialKey{}
	for _, sh := range p.GetShares() {
		if _, dup := shares[sh.GetNodeId()]; dup || !bytes.Equal(sh.GetCredentialPubkey(), p.GetNewPubkey()) ||
			len(sh.GetSealedKey()) != 32+box.AnonymousOverhead {
			return reject("share for %q: duplicate, other key or size", sh.GetNodeId())
		}
		shares[sh.GetNodeId()] = sh
	}
	if len(shares) != len(receivers) {
		return reject("%d shares, %d credential nodes with a share key", len(shares), len(receivers))
	}
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM credential_key_shares`); err != nil {
		return err
	}
	for _, id := range receivers {
		sh, ok := shares[id]
		if !ok {
			return reject("share for node %s is missing", id)
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO credential_key_shares VALUES (?, ?, ?, ?)`, id, p.GetNewPubkey(),
			sh.GetSealedKey(), a.env.GetSigner()); err != nil {
			return err
		}
	}
	if _, err = a.tx.ExecContext(ctx, `UPDATE networks SET credential_rotation_due = 0 WHERE id = ?`, net.id); err != nil {
		return err
	}
	if on, err := gateOpen(ctx, a, FeatureCredentialKey); err != nil || !on {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET credential_pubkey = ? WHERE id = ?`, p.GetNewPubkey(), net.id)
	return err
}

// checkStateKey refuses a key that is not the credential key of the state (ADR-0078), when the gate is open and the
// state has a key.
func checkStateKey(ctx context.Context, a *apply, netID string, key []byte, what string) error {
	if on, err := gateOpen(ctx, a, FeatureCredentialKey); err != nil || !on {
		return err
	}
	var cur []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT credential_pubkey FROM networks WHERE id = ?`, netID).Scan(&cur); err != nil {
		return err
	}
	if len(cur) > 0 && !bytes.Equal(cur, key) {
		return reject("%s is not the credential key of the state", what)
	}
	return nil
}

// applyRecordCredentialKey records the public credential key of the network once (ADR-0078, S-157): node-signed by
// an active credential node, only when the state has no key. A key that differs from the key of the shares is
// refused.
func applyRecordCredentialKey(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordCredentialKey{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordCredentialKey")
	}
	if len(p.GetCredentialPubkey()) != 32 {
		return reject("key size")
	}
	var creds int
	if err := a.tx.QueryRowContext(ctx, `SELECT credentials FROM nodes WHERE id = ? AND state = 'active'`,
		a.env.GetSigner()).Scan(&creds); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if creds != 1 {
		return reject("node %s is not an active credential node", a.env.GetSigner())
	}
	var cur []byte
	var due int
	if err := a.tx.QueryRowContext(ctx, `SELECT credential_pubkey, credential_rotation_due FROM networks WHERE id = ?`,
		net.id).Scan(&cur, &due); err != nil {
		return err
	}
	switch {
	case len(cur) > 0:
		return reject("the state has a credential key")
	case due == 1:
		return reject("a new credential key is due")
	}
	if other, err := existsTx(ctx, a, `SELECT 1 FROM credential_key_shares WHERE credential_pubkey != ?`,
		p.GetCredentialPubkey()); err != nil {
		return err
	} else if other {
		return reject("the key is not the key of the shares")
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET credential_pubkey = ? WHERE id = ?`, p.GetCredentialPubkey(), net.id)
	return err
}

// nodeArgs repeats the node ID for each parameter of q.
func nodeArgs(q, id string) []any {
	args := make([]any, strings.Count(q, "?"))
	for i := range args {
		args[i] = id
	}
	return args
}

// setVoterSettings sets the voter management of the network (plans/23, questions 96 and 98; risk high).
func (c *changeSet) setVoterSettings(ctx context.Context, o *raftv1.SetVoterSettings) error {
	if err := c.require(rolesAdmin, "SetVoterSettings"); err != nil {
		return err
	}
	switch {
	case o.GetManagement() != "manual" && o.GetManagement() != "automatic":
		return reject("voter management %q (manual or automatic)", o.GetManagement())
	case o.GetTarget() != 3 && o.GetTarget() != 5:
		return reject("voter target %d (3 or 5)", o.GetTarget())
	}
	if o.GetManagement() == "manual" {
		if err := c.exec(ctx, `DELETE FROM voter_recommendations WHERE network_id = ?`, c.net.id); err != nil {
			return err
		}
	}
	return c.exec(ctx, `UPDATE networks SET voter_management = ?, voter_target = ? WHERE id = ?`, o.GetManagement(),
		o.GetTarget(), c.net.id)
}

// applyRecommendVoter stores or clears the recommendation of the automatic voter management (question 98).
// Node-signed by an active voter (the leader); a recommendation only in the mode automatic, for an active
// non-voter.
func applyRecommendVoter(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecommendVoter{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecommendVoter")
	}
	var signerRole, management string
	if err := a.tx.QueryRowContext(ctx, `SELECT role FROM nodes WHERE id = ?`, a.env.GetSigner()).Scan(&signerRole); err != nil {
		return err
	}
	if err := a.tx.QueryRowContext(ctx, `SELECT voter_management FROM networks WHERE id = ?`, net.id).Scan(&management); err != nil {
		return err
	}
	if signerRole != "voter" {
		return reject("node %s is not a voter", a.env.GetSigner())
	}
	if p.GetPromoteNodeId() == "" {
		_, err := a.tx.ExecContext(ctx, `DELETE FROM voter_recommendations WHERE network_id = ?`, net.id)
		return err
	}
	if management != "automatic" {
		return reject("the voter management is %s", management)
	}
	if err := checkText("reason", p.GetReason(), 200); err != nil {
		return err
	}
	var role string
	err = a.tx.QueryRowContext(ctx, `SELECT role FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		p.GetPromoteNodeId(), net.id).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) || role != "nonvoter" {
		return reject("node %s is not an active non-voter", p.GetPromoteNodeId())
	}
	if err != nil {
		return err
	}
	var voter any
	if p.GetVoterNodeId() != "" {
		voter = p.GetVoterNodeId()
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO voter_recommendations VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (network_id) DO UPDATE SET
		promote_node_id = excluded.promote_node_id, voter_node_id = excluded.voter_node_id, reason = excluded.reason,
		since_ms = excluded.since_ms, made_by = excluded.made_by`, net.id, p.GetPromoteNodeId(), voter, p.GetReason(),
		p.GetSinceMs(), a.env.GetSigner())
	return err
}

// setReplicaStaleness sets max_replica_staleness (plans/08 G3; risk high).
func (c *changeSet) setReplicaStaleness(ctx context.Context, o *raftv1.SetReplicaStaleness) error {
	if err := c.require(rolesAdmin, "SetReplicaStaleness"); err != nil {
		return err
	}
	if ms := o.GetMaxStalenessMs(); ms != -1 && ms != 0 && ms < 3_600_000 {
		return reject("max replica staleness %d ms: -1 (off), 0 (the outage budget) or at least one hour", ms)
	}
	return c.exec(ctx, `UPDATE networks SET max_replica_staleness_ms = ? WHERE id = ?`, o.GetMaxStalenessMs(), c.net.id)
}

// RecoveryManifest returns the manifest of a recovered cluster: m with node the only voter (plans/08 G8).
func RecoveryManifest(m *signv1.Manifest, node string) {
	for _, n := range m.GetNodes() {
		n.Role = signv1.ManifestNode_ROLE_NONVOTER
		if n.GetId() == node {
			n.Role = signv1.ManifestNode_ROLE_VOTER
		}
	}
}

// applyRecoverCluster stores the manifest of a recovered cluster (plans/08 G8): the next version, signed by the
// offline root, with the signing node as the only voter. The roles in the state follow it.
func applyRecoverCluster(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecoverCluster{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecoverCluster")
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	prev := chain.Current()
	if len(prev.GetRootPubkey()) == 0 {
		return reject("a network without an offline root keeps its manifest after a recovery")
	}
	if err := chain.Append(p.GetManifest()); err != nil {
		return reject("the manifest: %v", err)
	}
	next := chain.Current()
	want := proto.Clone(prev).(*signv1.Manifest)
	RecoveryManifest(want, a.env.GetSigner())
	if !proto.Equal(&signv1.Manifest{RootPubkey: next.GetRootPubkey(), Nodes: next.GetNodes(),
		RemovedCaFingerprints: next.GetRemovedCaFingerprints()}, &signv1.Manifest{RootPubkey: want.GetRootPubkey(),
		Nodes: want.GetNodes(), RemovedCaFingerprints: want.GetRemovedCaFingerprints()}) {
		return reject("the manifest is not the current manifest with the signer as the only voter")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p.GetManifest())
	if err != nil {
		return err
	}
	bodyHash := sha256.Sum256(p.GetManifest().GetBody())
	for _, s := range []stmt{
		{`INSERT INTO manifests VALUES (?, ?, ?, ?)`, []any{net.id, next.GetVersion(), raw, bodyHash[:]}},
		{`UPDATE nodes SET role = CASE WHEN id = ? THEN 'voter' ELSE 'nonvoter' END WHERE network_id = ? AND state = 'active'`,
			[]any{a.env.GetSigner(), net.id}},
		{`DELETE FROM voter_recommendations WHERE network_id = ?`, []any{net.id}},
	} {
		if _, err := a.tx.ExecContext(ctx, s.q, s.args...); err != nil {
			return err
		}
	}
	// Plan 77 §4.5: the entries that the lost voters did not replicate are lost: a new warm-up.
	return restartIdentityCert(ctx, a)
}

// setTelemetryExport sets the OTLP endpoint of the server nodes (plans/12; risk high: logs and traces go out of the
// cluster). https://, or http:// for a loopback address (a local collector).
func (c *changeSet) setTelemetryExport(ctx context.Context, o *raftv1.SetTelemetryExport) error {
	if err := c.require(rolesAdmin, "SetTelemetryExport"); err != nil {
		return err
	}
	if e := o.GetOtlpEndpoint(); e != "" {
		u, err := url.Parse(e)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || len(e) > 255 {
			return reject("OTLP endpoint %q: an URL https://host[:port][/path]", e)
		}
		ip := net.ParseIP(u.Hostname())
		loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
		if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
			return reject("OTLP endpoint %q: https (http only for a loopback address)", e)
		}
	}
	return c.exec(ctx, `UPDATE networks SET otlp_endpoint = ? WHERE id = ?`, o.GetOtlpEndpoint(), c.net.id)
}

// maxEndpointOverlap is the longest time that the old endpoints of a node stay in the configurations.
const maxEndpointOverlap = 90 * 24 * time.Hour

// setNodeEndpoints gives a server node new endpoints (plan 31, question 172): the next manifest has them (the
// voters and the root sign it), and the old endpoints stay in the configurations for the overlap.
func (c *changeSet) setNodeEndpoints(ctx context.Context, o *raftv1.SetNodeEndpoints) error {
	if err := c.require(rolesAdmin, "SetNodeEndpoints"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`, o.GetNodeId(),
		c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no active server node %q", o.GetNodeId())
	}
	if n := len(o.GetEndpoints()); n < 1 || n > 8 {
		return reject("%d Nebula endpoints (1 to 8)", n)
	}
	for _, e := range o.GetEndpoints() {
		host, port, err := net.SplitHostPort(e)
		if p, perr := strconv.Atoi(port); err != nil || perr != nil || p < 1 || p > 65535 || host == "" {
			return reject("Nebula endpoint %q is not host:port", e)
		}
	}
	if n := len(o.GetApiEndpoints()); n < 1 || n > 8 {
		return reject("%d API endpoints (1 to 8)", n)
	}
	for _, e := range o.GetApiEndpoints() {
		u, err := url.Parse(e)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() == "" || (u.Path != "" && u.Path != "/") {
			return reject("API endpoint %q is not https://host:port", e)
		}
	}
	if d := time.Duration(o.GetOverlapMs()) * time.Millisecond; d < 0 || d > maxEndpointOverlap {
		return reject("the overlap %s (0 to %s)", d, maxEndpointOverlap)
	}
	if err := c.nextManifest(ctx, o.GetManifest(), "the current manifest with the new endpoints of the node",
		func(m *signv1.Manifest) {
			for _, n := range m.GetNodes() {
				if n.GetId() == o.GetNodeId() {
					n.Endpoints, n.ApiEndpoints = o.GetEndpoints(), o.GetApiEndpoints()
				}
			}
		}); err != nil {
		return err
	}
	// The old endpoints: retired until the end of the overlap; the new ones: current.
	if err := c.exec(ctx, `UPDATE node_endpoints SET retired_until_ms = ? WHERE node_id = ? AND retired_until_ms IS NULL`,
		c.now+o.GetOverlapMs(), o.GetNodeId()); err != nil {
		return err
	}
	for _, e := range o.GetEndpoints() {
		if err := c.exec(ctx, `INSERT INTO node_endpoints (node_id, endpoint, retired_until_ms) VALUES (?, ?, NULL)
			ON CONFLICT (node_id, endpoint) DO UPDATE SET retired_until_ms = NULL`, o.GetNodeId(), e); err != nil {
			return err
		}
	}
	return nil
}

// credentialRolesGate reports whether the checks of the credential nodes in the manifest apply (S-10, ADR-0058):
// when all nodes know SetCredentialNodes.
func credentialRolesGate(ctx context.Context, a *apply) (bool, error) {
	return gateOpen(ctx, a, featureOp(73))
}

// setCredentialNodes sets the credential nodes in the state and in the manifest (S-10, release 0.26, ADR-0058):
// the voters (or the offline root) sign which nodes are credential nodes, and the edge trusts only these. The list
// is complete: a node that is not in it loses the setting (its share goes, and the credential key is due for a new
// key); a new one needs a share key.
func (c *changeSet) setCredentialNodes(ctx context.Context, o *raftv1.SetCredentialNodes) error {
	if err := c.require(rolesAdmin, "SetCredentialNodes"); err != nil {
		return err
	}
	chain, err := loadChain(ctx, c.apply, c.net.id)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, id := range o.GetNodeIds() {
		if want[id] {
			return reject("SetCredentialNodes: node %s twice", id)
		}
		if _, _, err := c.activeNode(ctx, id); err != nil {
			return err
		}
		want[id] = true
	}
	if len(want) == 0 {
		return reject("SetCredentialNodes: at least one credential node")
	}
	rows, err := c.tx.QueryContext(ctx, `SELECT id, name, credentials, length(coalesce(credential_share_pubkey, ''))
		FROM nodes WHERE network_id = ? AND state = 'active' ORDER BY id`, c.net.id)
	if err != nil {
		return err
	}
	type node struct {
		id, name    string
		creds, keyN int
	}
	var nodes []node
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.id, &n.name, &n.creds, &n.keyN); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	prev := chain.Current()
	same := prev.GetCredentialRoles()
	for _, n := range nodes {
		same = same && want[n.id] == (n.creds == 1)
	}
	if same {
		return reject("SetCredentialNodes: the manifest has these credential nodes already")
	}
	if err := c.nextManifest(ctx, o.GetManifest(), "the current manifest with the credential nodes", func(m *signv1.Manifest) {
		m.CredentialRoles = true
		for _, n := range m.GetNodes() {
			n.Credential = want[n.GetId()]
		}
	}); err != nil {
		return err
	}
	// First the new ones, then the drop: the last credential node never goes (dropCredentials).
	for _, n := range nodes {
		if want[n.id] && n.creds != 1 {
			if n.keyN != 32 {
				return reject("node %s has no share key yet (a node reports it after its start)", n.name)
			}
			if err := c.exec(ctx, `UPDATE nodes SET credentials = 1 WHERE id = ?`, n.id); err != nil {
				return err
			}
		}
	}
	for _, n := range nodes {
		if !want[n.id] && n.creds == 1 {
			if err := c.dropCredentials(ctx, n.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// resealOthers puts the other values that are sealed to the credential key (S-74: the client secrets of the IdPs,
// the refresh tokens, the webhook) sealed to the new key into the state. A value that the node could not open is not
// in the command: it is cleared (a refresh token: a new login; the webhook: the owner sets it again). Before the gate
// check/fixes-0.33 the fields are refused (an older node would not apply them).
func resealOthers(ctx context.Context, a *apply, networkID string, p *raftv1.RotateCredentialKey) error {
	fix, err := fixes033(ctx, a)
	if err != nil {
		return err
	}
	if !fix {
		if len(p.GetIdpClients())+len(p.GetRefreshTokens())+len(p.GetWebhookSecret())+len(p.GetWebhookUrl()) > 0 {
			return reject("RotateCredentialKey: the values of release 0.33 before the gate %s", featureFixes033)
		}
		return nil
	}
	clients := map[string][]byte{}
	for _, c := range p.GetIdpClients() {
		k := c.GetIdpId() + "\x00" + c.GetKind()
		if _, dup := clients[k]; dup || len(c.GetData()) == 0 || len(c.GetData()) > maxCredentialRecord {
			return reject("the secret of the client %s %s: duplicate or size", c.GetIdpId(), c.GetKind())
		}
		clients[k] = c.GetData()
	}
	rows, err := a.tx.QueryContext(ctx, `SELECT c.idp_id, c.kind FROM idp_clients c JOIN idps i ON i.id = c.idp_id
		WHERE i.network_id = ? AND c.secret IS NOT NULL`, networkID)
	if err != nil {
		return err
	}
	var keys [][2]string
	for rows.Next() {
		var k [2]string
		if err := rows.Scan(&k[0], &k[1]); err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, k)
	}
	rows.Close()
	for _, k := range keys {
		data := clients[k[0]+"\x00"+k[1]] // nil: cleared
		delete(clients, k[0]+"\x00"+k[1])
		if _, err := a.tx.ExecContext(ctx, `UPDATE idp_clients SET secret = ? WHERE idp_id = ? AND kind = ?`, data, k[0], k[1]); err != nil {
			return err
		}
	}
	if len(clients) > 0 {
		return reject("a secret of a client that the state does not have")
	}
	tokens := map[string][]byte{}
	for _, t := range p.GetRefreshTokens() {
		if _, dup := tokens[t.GetUserId()]; dup || len(t.GetData()) == 0 || len(t.GetData()) > maxCredentialRecord {
			return reject("the refresh token of %s: duplicate or size", t.GetUserId())
		}
		tokens[t.GetUserId()] = t.GetData()
	}
	users, err := column(ctx, a.tx, `SELECT p.user_id FROM idp_proofs p JOIN users u ON u.id = p.user_id
		WHERE u.network_id = ? AND p.refresh_token IS NOT NULL ORDER BY p.user_id`, networkID)
	if err != nil {
		return err
	}
	for _, u := range users {
		data := tokens[u] // nil: cleared
		delete(tokens, u)
		if _, err := a.tx.ExecContext(ctx, `UPDATE idp_proofs SET refresh_token = ? WHERE user_id = ?`, data, u); err != nil {
			return err
		}
	}
	if len(tokens) > 0 {
		return reject("a refresh token of a user that the state does not have")
	}
	w, ok, err := LoadWebhook(ctx, a.tx, networkID)
	if err != nil {
		return err
	}
	sec, u := p.GetWebhookSecret(), p.GetWebhookUrl()
	switch {
	case !ok && len(sec)+len(u) > 0:
		return reject("a webhook that the state does not have")
	case ok && (len(sec) == 0 || len(u) == 0): // unreadable: the owner sets it again
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM webhook_events WHERE network_id = ? AND state = 'waiting'`,
			networkID); err != nil {
			return err
		}
		_, err = a.tx.ExecContext(ctx, `DELETE FROM webhooks WHERE network_id = ?`, networkID)
		return err
	case ok:
		if len(sec) > maxWebhookSecret || len(u) > maxWebhookURL+maxWebhookSecret {
			return reject("the webhook: size")
		}
		_ = w
		_, err = a.tx.ExecContext(ctx, `UPDATE webhooks SET sealed_secret = ?, sealed_url = ? WHERE network_id = ?`, sec, u,
			networkID)
		return err
	}
	return nil
}
