package fsm

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

// newNodeRequest returns the signed request of a new server node.
func (n *adminNet) newNodeRequest(name string) (*signv1.Signed, *signv1.NodeJoinRequest) {
	s, req, _ := n.newNodeRequestKey(name)
	return s, req
}

// newNodeRequestKey is newNodeRequest, also with the key of the new node.
func (n *adminNet) newNodeRequestKey(name string) (*signv1.Signed, *signv1.NodeJoinRequest, sign.Signer) {
	return n.newNodeRequestWith(name, nil)
}

// newNodeRequestWith is newNodeRequestKey with an edit of the request before its signature.
func (n *adminNet) newNodeRequestWith(name string, edit func(*signv1.NodeJoinRequest)) (*signv1.Signed,
	*signv1.NodeJoinRequest, sign.Signer) {
	t := n.t
	t.Helper()
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA(name, 365*24*time.Hour, n.f.now)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.Cert.MarshalPEM()
	pin := make([]byte, 32)
	_, _ = rand.Read(pin)
	req := &signv1.NodeJoinRequest{Version: 1, NodeId: newID(t, ids.Node, n.f.now), Name: name, ApiPubkey: key.Public().Key,
		TlsSpkiHash: pin, CaCertificate: caPEM, Endpoints: []string{"192.0.2.2:4242"},
		ApiEndpoints: []string{"https://192.0.2.2:4242"}, CreatedMs: n.now, CredentialSharePubkey: pin}
	if edit != nil {
		edit(req)
	}
	s, err := sign.SignMessage(sign.PurposeNodeJoin, req, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, req, key
}

// nextManifest returns the manifest after the current one of the state, with the edit, signed by the signers.
func (n *adminNet) nextManifest(edit func(*signv1.Manifest), by ...sign.Signer) *signv1.Signed {
	t := n.t
	t.Helper()
	rows, err := n.db.Query(`SELECT signed FROM manifests ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	var raws [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		raws = append(raws, raw)
	}
	rows.Close()
	var chain *manifest.Chain
	for _, raw := range raws {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			t.Fatal(err)
		}
		if chain == nil {
			chain, err = manifest.New(s, manifest.Fingerprint(s))
		} else {
			err = chain.Append(s)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	m := proto.Clone(chain.Current()).(*signv1.Manifest)
	edit(m)
	body, err := chain.Next(m)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, body, by...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func withNode(req *signv1.NodeJoinRequest, role signv1.ManifestNode_Role) func(*signv1.Manifest) {
	return func(m *signv1.Manifest) {
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: req.GetNodeId(), Name: req.GetName(), Role: role,
			ApiPubkey: req.GetApiPubkey(), TlsSpkiHash: req.GetTlsSpkiHash(), CaCertificate: req.GetCaCertificate(),
			Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints(), VotePubkey: req.GetVotePubkey()})
	}
}

// TestAddNode (plans/23, question 95): a new server node with the next manifest, signed by the offline root.
func TestAddNode(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	plain := n.addUser("pat")
	sreq, req := n.newNodeRequest("n2")
	add := func(m *signv1.Signed, role string) *raftv1.AddNode {
		return &raftv1.AddNode{Request: sreq, Role: role, Manifest: m}
	}
	good := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)

	// Rejections.
	wantReject(t, n.apply(n.changeSet(plain, ops(add(good, "voter")), nil)), "AddNode needs")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add(n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER),
		n.f.node), "voter")), nil)), "manifest")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add(good, "nonvoter")), nil)), "not the current manifest with the new node")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add(n.nextManifest(func(m *signv1.Manifest) {
		withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
		m.Nodes[0].Name = "renamed"
	}, n.f.root), "voter")), nil)), "not the current manifest")
	other, _ := n.newNodeRequest("n3")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: &signv1.Signed{Body: sreq.GetBody(),
		Signatures: other.GetSignatures()}, Role: "voter", Manifest: good}), nil)), "signature of the new node key")

	// Applied: the node, its address (host number 2), its CA and the manifest version 2.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(add(good, "voter")), nil)))
	var role, ip4, state string
	if err := n.db.QueryRow(`SELECT role, ip4, state FROM nodes WHERE id = ?`, req.GetNodeId()).Scan(&role, &ip4, &state); err != nil ||
		role != "voter" || ip4 != "10.87.0.2" || state != "active" {
		t.Fatalf("node %s %s %s %v", role, ip4, state, err)
	}
	for table, want := range map[string]int{"nodes": 2, "node_cas": 2, "manifests": 2, "node_endpoints": 2} {
		if got := count(t, n.db, table); got != want {
			t.Errorf("%s: %d rows, want %d", table, got, want)
		}
	}
	// The same node again.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(add(n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root),
		"voter")), nil)), "exists")
}

// TestAddNodeWithoutRoot: without an offline root, a manifest signed by the voters in the operation is applied at
// once.
func TestAddNodeWithoutRoot(t *testing.T) {
	n := newAdminNet(t)
	sreq, req := n.newNodeRequest("n2")
	m := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_NONVOTER), n.f.node)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "nonvoter", Manifest: m}), nil)))
	var role string
	if err := n.db.QueryRow(`SELECT role FROM nodes WHERE id = ?`, req.GetNodeId()).Scan(&role); err != nil || role != "nonvoter" {
		t.Fatalf("role %q %v", role, err)
	}
}

func (n *adminNet) signManifest(by sign.Signer, signer, csID string, body []byte) []byte {
	m, _ := sign.Sign(sign.PurposeManifest, body, by)
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.SignManifest{ChangeSetId: csID,
		Signature: m.GetSignatures()[0], TimeMs: n.now}, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_SIGN_MANIFEST,
		Payload: s.Body, Signer: signer, Signatures: s.Signatures})
	return data
}

// TestSignatureRound (plans/23): without an offline root and without the signatures of the voters, an approved
// change set with a manifest waits as "approved"; the voters sign its manifest (SignManifest), then it is applied.
func TestSignatureRound(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	sreq, req := n.newNodeRequest("n2")
	m := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER)) // no signature
	// Version 1 can not wait for the signatures.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m}), nil)),
		"use ApplyChangeSet version 2")
	data, id := n.propose(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	if state := n.state(id); state != "approved" {
		t.Fatalf("change set %s: %q", id, state)
	}
	if count(t, n.db, "nodes") != 1 || count(t, n.db, "manifests") != 1 {
		t.Fatal("the change set was applied before the signatures")
	}
	// Two manifest changes in one change set.
	sreq3, req3 := n.newNodeRequest("n3")
	m3 := n.nextManifest(withNode(req3, signv1.ManifestNode_ROLE_VOTER))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m},
		&raftv1.AddNode{Request: sreq3, Role: "voter", Manifest: m3}), nil)), "only once")

	// Rejections: not a node, a signature of another body, not a change set in "approved".
	wantReject(t, n.apply(n.signManifest(n.owner.key, node, id, m.GetBody())), "signature")
	wantReject(t, n.apply(n.signManifest(n.f.node, node, id, []byte("other"))), "manifest signature")
	wantReject(t, n.apply(n.signManifest(n.f.node, node, "chs_none", m.GetBody())), "no change set")

	// The signature of the voter: the change set is applied with the manifest and the signature.
	mustApply(t, n.apply(n.signManifest(n.f.node, node, id, m.GetBody())))
	if state := n.state(id); state != "applied" {
		t.Fatalf("state %q", state)
	}
	for table, want := range map[string]int{"nodes": 2, "manifests": 2} {
		if got := count(t, n.db, table); got != want {
			t.Errorf("%s: %d rows, want %d", table, got, want)
		}
	}
	var raw []byte
	if err := n.db.QueryRow(`SELECT signed FROM manifests WHERE version = 2`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	stored := &signv1.Signed{}
	if err := proto.Unmarshal(raw, stored); err != nil || len(stored.GetSignatures()) != 1 {
		t.Fatalf("stored manifest: %d signatures %v", len(stored.GetSignatures()), err)
	}
	wantReject(t, n.apply(n.signManifest(n.f.node, node, id, m.GetBody())), "not approved")
}

// TestSignatureRoundAfterApprovals: with four-eyes, the voters can sign only after the second approval.
func TestSignatureRoundAfterApprovals(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	sreq, req := n.newNodeRequest("n2")
	m := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER))
	data, id := n.propose(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	if state := n.state(id); state != "proposed" {
		t.Fatalf("state %q, want proposed", state)
	}
	wantReject(t, n.apply(n.signManifest(n.f.node, node, id, m.GetBody())), "is proposed, not approved")
	mustApply(t, n.apply(n.decide(bob, id, raftv1.Approval_DECISION_APPROVE, true, n.now)))
	if state := n.state(id); state != "approved" {
		t.Fatalf("state %q, want approved", state)
	}
	mustApply(t, n.apply(n.signManifest(n.f.node, node, id, m.GetBody())))
	if state := n.state(id); state != "applied" || count(t, n.db, "nodes") != 2 {
		t.Fatalf("state %q", state)
	}
}

// TestSetNodeRoleAndRemove (plans/23): promote, demote and remove a server node with the next manifest.
func TestSetNodeRoleAndRemove(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)))
	n2 := req.GetNodeId()
	setRole := func(id string, r signv1.ManifestNode_Role) func(*signv1.Manifest) {
		return func(m *signv1.Manifest) {
			for _, x := range m.GetNodes() {
				if x.GetId() == id {
					x.Role = r
				}
			}
		}
	}
	nodeRole := func(id string) string {
		var r string
		_ = n.db.QueryRow(`SELECT role FROM nodes WHERE id = ?`, id).Scan(&r)
		return r
	}

	// Demote n2; the manifest must have the new role, signed by the root.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRole{NodeId: n2, Role: "nonvoter",
		Manifest: n.nextManifest(setRole(n2, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)), "with the new role")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRole{NodeId: n2, Role: "voter",
		Manifest: n.nextManifest(setRole(n2, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)), "a voter already")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRole{NodeId: n2, Role: "nonvoter",
		Manifest: n.nextManifest(setRole(n2, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}), nil)))
	if nodeRole(n2) != "nonvoter" || count(t, n.db, "manifests") != 3 {
		t.Fatalf("after demote: %s, %d manifests", nodeRole(n2), count(t, n.db, "manifests"))
	}
	// The last voter can not be demoted or removed.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRole{NodeId: n1, Role: "nonvoter",
		Manifest: n.nextManifest(setRole(n1, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}), nil)), "no voter")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: n1,
		Manifest: n.nextManifest(func(m *signv1.Manifest) { m.Nodes = m.Nodes[1:] }, n.f.root)}), nil)), "manifest")

	// Remove n2: the manifest without it, with the fingerprint of its CA.
	var caFP []byte
	if err := n.db.QueryRow(`SELECT fingerprint FROM node_cas WHERE node_id = ?`, n2).Scan(&caFP); err != nil {
		t.Fatal(err)
	}
	without := func(m *signv1.Manifest) { m.Nodes = m.Nodes[:1] }
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: n2,
		Manifest: n.nextManifest(without, n.f.root)}), nil)), "without the node")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: n2,
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			without(m)
			m.RemovedCaFingerprints = append(m.RemovedCaFingerprints, caFP)
		}, n.f.root)}), nil)))
	var state, caState string
	if err := n.db.QueryRow(`SELECT n.state, c.state FROM nodes n JOIN node_cas c ON c.node_id = n.id WHERE n.id = ?`, n2).
		Scan(&state, &caState); err != nil || state != "removed" || caState != "removed" {
		t.Fatalf("after remove: %s %s %v", state, caState, err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: n2,
		Manifest: n.nextManifest(func(*signv1.Manifest) {}, n.f.root)}), nil)), "no active server node")
}

func (n *adminNet) share(by sign.Signer, signer string, p *raftv1.ShareCredentialKey) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_SHARE_CREDENTIAL_KEY,
		Payload: s.Body, Signer: signer, Signatures: s.Signatures})
	return data
}

// TestShareCredentialKey (plans/07, plans/23): a voter is a credential node; a credential node shares the key with
// it. A non-voter is not a credential node.
func TestShareCredentialKey(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq2, req2 := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq2, Role: "voter",
		Manifest: n.nextManifest(withNode(req2, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)))
	sreq3, req3 := n.newNodeRequest("n3")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq3, Role: "nonvoter",
		Manifest: n.nextManifest(withNode(req3, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}), nil)))
	var c2, c3 int
	_ = n.db.QueryRow(`SELECT credentials FROM nodes WHERE id = ?`, req2.GetNodeId()).Scan(&c2)
	_ = n.db.QueryRow(`SELECT credentials FROM nodes WHERE id = ?`, req3.GetNodeId()).Scan(&c3)
	if c2 != 1 || c3 != 0 {
		t.Fatalf("credentials: voter %d, non-voter %d", c2, c3)
	}
	key := bytes.Repeat([]byte{7}, 32)
	sealed := bytes.Repeat([]byte{8}, 32+box.AnonymousOverhead)
	good := &raftv1.ShareCredentialKey{NodeId: req2.GetNodeId(), CredentialPubkey: key, SealedKey: sealed}
	wantReject(t, n.apply(n.share(n.owner.key, n1, good)), "signature")
	wantReject(t, n.apply(n.share(n.f.node, n1, &raftv1.ShareCredentialKey{NodeId: req3.GetNodeId(), CredentialPubkey: key,
		SealedKey: sealed})), "not a credential node")
	wantReject(t, n.apply(n.share(n.f.node, n1, &raftv1.ShareCredentialKey{NodeId: req2.GetNodeId(), CredentialPubkey: key,
		SealedKey: sealed[:40]})), "key sizes")
	mustApply(t, n.apply(n.share(n.f.node, n1, good)))
	if count(t, n.db, "credential_key_shares") != 1 {
		t.Fatal("no share")
	}
}

// TestCredentialRotation (plans/07): when a credential node loses the setting, the credential key is due for a new
// key; a credential node replaces all records and the shares in one command.
func TestCredentialRotation(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)))
	n2 := req.GetNodeId()
	if _, err := n.db.Exec(`INSERT INTO credentials VALUES ('crd_1', ?, 'password', x'01', 0, NULL, 0)`, n.owner.user); err != nil {
		t.Fatal(err)
	}
	due := func() int {
		var d int
		_ = n.db.QueryRow(`SELECT credential_rotation_due FROM networks`).Scan(&d)
		return d
	}
	newKey := bytes.Repeat([]byte{9}, 32)
	sealed := bytes.Repeat([]byte{8}, 32+box.AnonymousOverhead)
	records := func() []*raftv1.SealedCredential {
		ids, err := column(ctx, n.db, `SELECT id FROM credentials ORDER BY id`)
		if err != nil || len(ids) == 0 {
			t.Fatalf("credentials: %v %v", ids, err)
		}
		var out []*raftv1.SealedCredential
		for _, id := range ids {
			out = append(out, &raftv1.SealedCredential{Id: id, Data: []byte("new " + id)})
		}
		return out
	}
	rotate := func(p *raftv1.RotateCredentialKey) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_ROTATE_CREDENTIAL_KEY,
			Payload: s.Body, Signer: n1, Signatures: s.Signatures})
		return data
	}
	old := bytes.Repeat([]byte{1}, 32)

	wantReject(t, n.apply(rotate(&raftv1.RotateCredentialKey{OldPubkey: old, NewPubkey: newKey, Records: records()})), "no new credential key is due")
	// n2 loses the setting: a new key is due. The last credential node (n1) can not lose it.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeCredentials{NodeId: n2, Credentials: false}), nil)))
	if due() != 1 {
		t.Fatal("no rotation due after the setting off")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeCredentials{NodeId: n1, Credentials: false}), nil)),
		"last credential node")
	// Incomplete records or a share for a node that is not a credential node: rejected.
	wantReject(t, n.apply(rotate(&raftv1.RotateCredentialKey{OldPubkey: old, NewPubkey: newKey, Records: records()[1:]})), "records")
	wantReject(t, n.apply(rotate(&raftv1.RotateCredentialKey{OldPubkey: old, NewPubkey: newKey, Records: records(),
		Shares: []*raftv1.ShareCredentialKey{{NodeId: n2, CredentialPubkey: newKey, SealedKey: sealed}}})), "shares")
	recs := records()
	mustApply(t, n.apply(rotate(&raftv1.RotateCredentialKey{OldPubkey: old, NewPubkey: newKey, Records: recs})))
	var data []byte
	if err := n.db.QueryRow(`SELECT data FROM credentials WHERE id = ?`, recs[0].GetId()).Scan(&data); err != nil ||
		string(data) != "new "+recs[0].GetId() || due() != 0 {
		t.Fatalf("after the rotation: %q %v, due %d", data, err, due())
	}

	// n1 reports its share key; n2 gets the setting again (it has a share key).
	report := &raftv1.ReportNodeVersion{NodeId: n1, BinaryVersion: "0.6.0", Features: Features(),
		CredentialSharePubkey: bytes.Repeat([]byte{5}, 32)}
	mustApply(t, n.apply(n.report(n.f.node, n1, report)))
	var shareKeys int
	_ = n.db.QueryRow(`SELECT count(*) FROM nodes WHERE id = ? AND credential_share_pubkey IS NOT NULL`, n1).Scan(&shareKeys)
	if shareKeys != 1 {
		t.Fatal("share key of n1 not stored")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeCredentials{NodeId: n2, Credentials: true}), nil)))
	// Removing a credential node makes a new key due.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: n2,
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			m.Nodes = m.Nodes[:1]
			var fp []byte
			_ = n.db.QueryRow(`SELECT fingerprint FROM node_cas WHERE node_id = ?`, n2).Scan(&fp)
			m.RemovedCaFingerprints = append(m.RemovedCaFingerprints, fp)
		}, n.f.root)}), nil)))
	if due() != 1 {
		t.Fatal("no rotation due after the removal of a credential node")
	}

	// S-74 (SR-2026-12-03): with the gate check/fixes-0.33 the rotation also seals the client secrets of the IdPs, the
	// refresh tokens and the webhook to the new key; a value that the node could not open is cleared.
	for _, q := range []string{
		`INSERT INTO idps (id, network_id, name, issuer, key_claim, login_claim, coupling, insecure_http, created_ms)
			SELECT 'idp_1', id, 'corp', 'https://idp.example.com', 'sub', 'email', 'account', 0, 1 FROM networks`,
		`INSERT INTO idp_clients VALUES ('idp_1', 'browser', 'mg', 'secret', x'01'), ('idp_1', 'web', 'mgw', 'secret', x'02')`,
		`INSERT INTO idp_proofs (user_id, idp_id, client_kind, refresh_token, account_at_ms, seen_at_ms, auth_at_ms)
			VALUES ('` + n.owner.user + `', 'idp_1', 'browser', x'03', 1, 1, 1)`,
		`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
			SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`,
		// Plan 44 §3.1: the secrets of the backup targets (bkt_1 opens, bkt_2 does not; a change of bkt_1 waits).
		`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms) SELECT 'bkt_1', id, 's3', 's3', x'', x'06', 'active', 1 FROM networks`,
		`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms) SELECT 'bkt_2', id, 'dav', 'webdav', x'', x'07', 'active', 1 FROM networks`,
		`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms) SELECT 'bkt_3', id, 'spool', 'spool', x'', NULL, 'active', 1 FROM networks`,
		`INSERT INTO pending_activations SELECT id, 'backup_target', 'bkt_1', x'6201aa', NULL, 9, 'chg_1', 1 FROM networks`,
	} {
		if _, err := n.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	p074 := &raftv1.RotateCredentialKey{OldPubkey: newKey, NewPubkey: bytes.Repeat([]byte{7}, 32), Records: records(),
		IdpClients:    []*raftv1.SealedIdpClient{{IdpId: "idp_1", Kind: "browser", Data: []byte("new browser")}},
		RefreshTokens: []*raftv1.SealedRefreshToken{{UserId: n.owner.user, Data: []byte("new token")}},
		WebhookSecret: []byte("new secret"), WebhookUrl: []byte("new url"),
		BackupSecrets: []*raftv1.SealedBackupSecret{{TargetId: "bkt_1", Data: bytes.Repeat([]byte{8}, 48)},
			{TargetId: "bkt_1", Pending: true, Data: bytes.Repeat([]byte{9}, 48)}},
		Shares: []*raftv1.ShareCredentialKey{{NodeId: n1, CredentialPubkey: bytes.Repeat([]byte{7}, 32), SealedKey: sealed}}}
	mustApply(t, n.apply(rotate(p074)))
	var browser, web, token, wsec, wurl []byte
	_ = n.db.QueryRow(`SELECT secret FROM idp_clients WHERE kind = 'browser'`).Scan(&browser)
	_ = n.db.QueryRow(`SELECT secret FROM idp_clients WHERE kind = 'web'`).Scan(&web)
	_ = n.db.QueryRow(`SELECT refresh_token FROM idp_proofs`).Scan(&token)
	_ = n.db.QueryRow(`SELECT sealed_secret, sealed_url FROM webhooks`).Scan(&wsec, &wurl)
	if string(browser) != "new browser" || web != nil || string(token) != "new token" || string(wsec) != "new secret" ||
		string(wurl) != "new url" || due() != 0 {
		t.Fatalf("after the rotation of S-74: %q %q %q %q %q, due %d", browser, web, token, wsec, wurl, due())
	}
	got := map[string]string{}
	rows, _ := n.db.Query(`SELECT id, state, coalesce(hex(sealed_secret), '') FROM backup_targets`)
	for rows.Next() {
		var id, state, sec string
		_ = rows.Scan(&id, &state, &sec)
		got[id] = state + " " + sec
	}
	rows.Close()
	var pending []byte
	_ = n.db.QueryRow(`SELECT value FROM pending_activations`).Scan(&pending)
	pt := &raftv1.BackupTarget{}
	_ = proto.Unmarshal(pending, pt)
	if got["bkt_1"] != "active "+strings.Repeat("08", 48) || got["bkt_2"] != "credentials-missing " ||
		got["bkt_3"] != "active " || !bytes.Equal(pt.GetSealedSecret(), bytes.Repeat([]byte{9}, 48)) {
		t.Fatalf("the backup secrets after the rotation: %v, pending %x", got, pt.GetSealedSecret())
	}
}

func (n *adminNet) recommend(by sign.Signer, signer string, p *raftv1.RecommendVoter) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECOMMEND_VOTER,
		Payload: s.Body, Signer: signer, Signatures: s.Signatures})
	return data
}

// TestVoterRecommendation (questions 96 and 98): the settings, and the recommendation of the automatic voter
// management: only in the mode automatic, for an active non-voter; a promotion clears it.
func TestVoterRecommendation(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "nonvoter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}), nil)))
	n2 := req.GetNodeId()
	rec := &raftv1.RecommendVoter{PromoteNodeId: n2, Reason: "1 voter, target 3", SinceMs: 1}

	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetVoterSettings{Management: "auto", Target: 3}), nil)), "manual or automatic")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetVoterSettings{Management: "automatic", Target: 4}), nil)), "3 or 5")
	wantReject(t, n.apply(n.recommend(n.f.node, n1, rec)), "the voter management is manual")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetVoterSettings{Management: "automatic", Target: 3}), nil)))
	wantReject(t, n.apply(n.recommend(n.f.node, n1, &raftv1.RecommendVoter{PromoteNodeId: n1, Reason: "x"})), "not an active non-voter")
	mustApply(t, n.apply(n.recommend(n.f.node, n1, rec)))
	if count(t, n.db, "voter_recommendations") != 1 {
		t.Fatal("no recommendation")
	}
	// The promotion clears it.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRole{NodeId: n2, Role: "voter",
		Manifest: n.nextManifest(func(m *signv1.Manifest) { m.Nodes[1].Role = signv1.ManifestNode_ROLE_VOTER }, n.f.root)}), nil)))
	if count(t, n.db, "voter_recommendations") != 0 {
		t.Fatal("the recommendation stays after the promotion")
	}
	// A clear is always possible; the mode manual deletes a recommendation.
	mustApply(t, n.apply(n.recommend(n.f.node, n1, &raftv1.RecommendVoter{})))
}

// TestIPPoolLease (plans/07): a node leases free device addresses; the normal allocation skips leased addresses;
// a node enrolls with an address of its own lease (the lease of the address ends), not of another lease.
func TestIPPoolLease(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	netID := n.f.payload.GetNetworkId()
	lease := func(count uint32) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.LeaseIPPool{Count: count, TimeMs: n.now}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_LEASE_IP_POOL,
			Payload: s.Body, Signer: n1, Signatures: s.Signatures})
		return data
	}
	leased := func() []uint32 {
		rows, err := n.db.Query(`SELECT host_number FROM ip_leases ORDER BY host_number`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []uint32
		for rows.Next() {
			var h uint32
			_ = rows.Scan(&h)
			out = append(out, h)
		}
		return out
	}
	wantReject(t, n.apply(lease(0)), "1 to 256")
	next, _, _, err := NextDeviceAddrs(ctx, n.db, netID, n.now)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(lease(3)))
	// From the top of the /16 (65534 is the last host): the normal allocation does not change.
	first := uint32(65532)
	if got := leased(); !slices.Equal(got, []uint32{first, first + 1, first + 2}) {
		t.Fatalf("lease %v, want %d to %d", got, first, first+2)
	}
	mustApply(t, n.apply(lease(3))) // already full: no change
	if n2, _, _, _ := NextDeviceAddrs(ctx, n.db, netID, n.now); n2 != next {
		t.Fatalf("the normal allocation gives %d after the lease, want %d", n2, next)
	}
	// The node enrolls with an address of its lease.
	n.addProfileToken("fleet", "auto", 0)
	p4, p6 := netip.MustParsePrefix(n.f.payload.GetCidr4()), netip.MustParsePrefix(n.f.payload.GetCidr6())
	a4, a6, err := hostAddrs(p4, p6, first)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.enroll("fleet", "web1", func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = a4.String(), a6.String() })))
	if got := leased(); slices.Contains(got, first) || len(got) != 2 {
		t.Fatalf("lease after the use: %v", got)
	}
	// An address in the lease of another node: refused.
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "nonvoter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_NONVOTER), n.f.root)}), nil)))
	n.exec(`UPDATE ip_leases SET node_id = ? WHERE host_number = ?`, req.GetNodeId(), first+1)
	b4, b6, _ := hostAddrs(p4, p6, first+1)
	wantReject(t, n.apply(n.enroll("fleet", "web2", func(p *raftv1.EnrollDevice) { p.Ip4, p.Ip6 = b4.String(), b6.String() })),
		"in the IP pool lease of node")
	// A removed node loses its lease.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveNode{NodeId: req.GetNodeId(),
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			m.Nodes = m.Nodes[:1]
			var fp []byte
			_ = n.db.QueryRow(`SELECT fingerprint FROM node_cas WHERE node_id = ?`, req.GetNodeId()).Scan(&fp)
			m.RemovedCaFingerprints = append(m.RemovedCaFingerprints, fp)
		}, n.f.root)}), nil)))
	if got := leased(); len(got) != 1 {
		t.Errorf("lease after the removal of n2: %v", got)
	}
}

// TestRevokeDeviceLocal (plans/07): the replay of a local revocation: signed by a device of an owner or admin; a
// user without an admin role can not revoke; a second replay changes nothing.
func TestRevokeDeviceLocal(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	n.enrollOther("db")
	var db string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&db); err != nil {
		t.Fatal(err)
	}
	plain := n.addUser("pat")
	revoke := func(user party) []byte {
		r, _ := sign.SignMessage(sign.PurposeRevokeLocal, &raftv1.LocalRevocation{Version: 1, DeviceId: db,
			UserId: user.user, TimeMs: n.now}, user.key)
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RevokeDeviceLocal{Revocation: r}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_LOCAL,
			Payload: s.Body, Signer: node, Signatures: s.Signatures})
		return data
	}
	wantReject(t, n.apply(revoke(plain)), "SetDeviceState needs one of the roles")
	state := func() string {
		var s string
		_ = n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, db).Scan(&s)
		return s
	}
	if state() == "revoked" {
		t.Fatal("revoked by a user without an admin role")
	}
	mustApply(t, n.apply(revoke(n.owner)))
	if state() != "revoked" {
		t.Fatalf("state %s after the replay", state())
	}
	mustApply(t, n.apply(revoke(n.owner))) // the second replay: no change
}

// TestRecoverCluster (plans/08 G8): after a recovery, the manifest signed by the root has the recovered node as the
// only voter; the roles in the state follow it. Without a root, the manifest stays.
func TestRecoverCluster(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq, req := n.newNodeRequest("n2")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)))
	recover := func(m *signv1.Signed) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecoverCluster{Manifest: m}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER,
			Payload: s.Body, Signer: n1, Signatures: s.Signatures})
		return data
	}
	wantReject(t, n.apply(recover(n.nextManifest(func(*signv1.Manifest) {}, n.f.root))), "only voter")
	wantReject(t, n.apply(recover(n.nextManifest(func(m *signv1.Manifest) { RecoveryManifest(m, n1) }, n.f.node))), "manifest")
	mustApply(t, n.apply(recover(n.nextManifest(func(m *signv1.Manifest) { RecoveryManifest(m, n1) }, n.f.root))))
	var role string
	if err := n.db.QueryRow(`SELECT role FROM nodes WHERE id = ?`, req.GetNodeId()).Scan(&role); err != nil || role != "nonvoter" {
		t.Fatalf("role of n2 after the recovery: %q %v", role, err)
	}

	// Without a root: rejected.
	m := newAdminNet(t)
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecoverCluster{Manifest: m.nextManifest(func(*signv1.Manifest) {}, m.f.node)}, m.f.node)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER,
		Payload: s.Body, Signer: m.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	wantReject(t, m.apply(data), "without an offline root")
}

// TestHostNamesOneNamespace (plan 26, ADR-0037): devices and server nodes share the names, because both can be
// <name>.<zone> in the DNS and both are selectors of the policy.
func TestHostNamesOneNamespace(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	var node, device string
	if err := n.db.QueryRow(`SELECT name FROM nodes LIMIT 1`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	if err := n.db.QueryRow(`SELECT name FROM devices WHERE id = ?`, n.owner.device).Scan(&device); err != nil {
		t.Fatal(err)
	}
	// The check is a feature (check/host-names): an older node would accept the name.
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: n.owner.device, Name: node}), nil)),
		"is in use")
	sreq, req := n.newNodeRequest(device)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)), "is in use")
}

// TestNodeGroups (plan 26, ADR-0037): the groups of a server node: the gate, the checks, the undo, the certificate
// of the node in the effects, and a grant through a group on the node is high.
func TestNodeGroups(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	var node, name string
	if err := n.db.QueryRow(`SELECT id, name FROM nodes LIMIT 1`).Scan(&node, &name); err != nil {
		t.Fatal(err)
	}
	g := n.group("services")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g), nil)))
	set := &raftv1.SetNodeGroups{NodeId: node, GroupIds: []string{g.Id}}
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeGroups{NodeId: "nod_nope"}), nil)), "no active server node")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeGroups{NodeId: node, GroupIds: []string{"grp_nope"}}), nil)),
		"does not exist")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(set), n.f.now.UnixMilli())
	if err != nil || !slices.Contains(rv.Effects.Certs, node) {
		t.Fatalf("effects: %+v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(set), nil)))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetNodeGroups().GetNodeId() != node || len(u[0].GetSetNodeGroups().GetGroupIds()) != 0 {
		t.Errorf("undo: %v", u)
	}
	groups, err := statemodel.NodeGroups(ctx, n.db, node)
	if err != nil || !slices.Equal(groups, []string{"mg:member", "services"}) {
		t.Errorf("node groups %v %v", groups, err)
	}
	rv, err = Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetPolicy{Text: "allow from any to group:services tcp/443\n"}),
		n.f.now.UnixMilli())
	if err != nil || rv.Risk != RiskHigh || !strings.Contains(strings.Join(rv.Warnings, "\n"), "server node "+name+" (a CA host)") {
		t.Errorf("grant through a group: risk %v, warnings %q, %v", rv.Risk, rv.Warnings, err)
	}
	// A deleted group leaves the node.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.Id}), nil)))
	if groups, err := statemodel.NodeGroups(ctx, n.db, node); err != nil || !slices.Equal(groups, []string{"mg:member"}) {
		t.Errorf("after the deletion: %v %v", groups, err)
	}
}

// TestNodeStrictOutbound (plan 26, question 119): strict outbound rules of a server node: the gate, the undo, and
// the compiled outbound rules of the node (not "any").
func TestNodeStrictOutbound(t *testing.T) {
	n := newAdminNet(t)
	ctx := context.Background()
	var node string
	if err := n.db.QueryRow(`SELECT id FROM nodes LIMIT 1`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	on := &raftv1.SetNodeStrictOutbound{NodeId: node, Strict: true}
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeStrictOutbound{NodeId: "nod_nope", Strict: true}), nil)),
		"no active server node")
	outbound := func() []policy.FirewallRule {
		c, err := compileState(ctx, n.db, n.f.payload.GetNetworkId())
		if err != nil {
			t.Fatal(err)
		}
		return c.out.Hosts[node].Firewall.Outbound
	}
	anyRule := policy.FirewallRule{Port: "any", Proto: policy.ProtoAny, Host: "any"}
	if !slices.Contains(outbound(), anyRule) {
		t.Fatalf("outbound before: %v", outbound())
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(on), nil)))
	if slices.Contains(outbound(), anyRule) {
		t.Errorf("outbound with strict: %v", outbound())
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetNodeStrictOutbound().GetStrict() {
		t.Errorf("undo: %v", u)
	}
}

// TestNodeRelay (ADR-0051, question 166): a server node as a relay: the gate, an unknown node, the switch in the
// state, the undo, and the risk (on: high; off: medium, devices behind NAT can lose their connection).
func TestNodeRelay(t *testing.T) {
	n := newAdminNet(t)
	var node string
	if err := n.db.QueryRow(`SELECT id FROM nodes LIMIT 1`).Scan(&node); err != nil {
		t.Fatal(err)
	}
	on := &raftv1.SetNodeRelay{NodeId: node, Relay: true}
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeRelay{NodeId: "nod_nope", Relay: true}), nil)),
		"no active server node")
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetNodeRelay{SetNodeRelay: on}}}); r != RiskHigh {
		t.Errorf("risk of on: %v", r)
	}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetNodeRelay{
		SetNodeRelay: &raftv1.SetNodeRelay{NodeId: node}}}}); r != RiskMedium {
		t.Errorf("risk of off: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(on), nil)))
	var relay bool
	if err := n.db.QueryRow(`SELECT relay FROM nodes WHERE id = ?`, node).Scan(&relay); err != nil || !relay {
		t.Fatalf("relay %v %v", relay, err)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetNodeRelay().GetRelay() {
		t.Errorf("undo: %v", u)
	}
}
