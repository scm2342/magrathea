package fsm

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// newKeys returns new keys of the node with their proof (signed by both new keys).
func (n *adminNet) newKeys(node string) (*signv1.Signed, *signv1.NodeKeys, sign.Signer, sign.Signer) {
	n.t.Helper()
	key, _, _ := sign.GenerateEd25519()
	vote, _, _ := sign.GenerateEd25519()
	pin, _ := tlspin.Pin(ed25519.PublicKey(key.Public().Key))
	k := &signv1.NodeKeys{Version: 1, NodeId: node, ApiPubkey: key.Public().Key, TlsSpkiHash: pin,
		VotePubkey: vote.Public().Key, CreatedMs: n.now}
	s, err := sign.SignMessage(sign.PurposeNodeKeys, k, key, vote)
	if err != nil {
		n.t.Fatal(err)
	}
	return s, k, key, vote
}

func keysEdit(k *signv1.NodeKeys) func(*signv1.Manifest) {
	return manifest.KeysEdit(k.GetNodeId(), k.GetApiPubkey(), k.GetTlsSpkiHash(), k.GetVotePubkey())
}

// TestNodeKeys (F11c of plan 30, ADR-0048): an admin asks for new keys; the node proposes them with their proof;
// with the signatures (one voter: its own), the manifest and the state have the new keys, and the old key signs no
// more.
func TestNodeKeys(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n1 := n.f.manifest.GetNodes()[0].GetId()
	propose := func(by sign.Signer, keys, m *signv1.Signed) []byte {
		return n.nodeCommand(by, n1, raftv1.CommandType_COMMAND_TYPE_PROPOSE_NODE_KEYS,
			&raftv1.ProposeNodeKeys{Keys: keys, Manifest: m})
	}
	sk, k, newKey, _ := n.newKeys(n1)
	wantReject(t, n.apply(propose(n.f.node, sk, n.nextManifest(keysEdit(k), n.f.node))), "no request")

	req := &raftv1.RequestNodeKeys{NodeId: n1}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_RequestNodeKeys{
		RequestNodeKeys: req}}}); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(req), nil)))

	onlyKey, ko, _, _ := func() (*signv1.Signed, *signv1.NodeKeys, sign.Signer, sign.Signer) {
		_, k, key, vote := n.newKeys(n1)
		s2, _ := sign.SignMessage(sign.PurposeNodeKeys, k, key) // without the proof of the vote key
		return s2, k, key, vote
	}()
	wantReject(t, n.apply(propose(n.f.node, onlyKey, n.nextManifest(keysEdit(ko), n.f.node))), "proof")
	wantReject(t, n.apply(propose(n.f.node, sk, n.nextManifest(func(m *signv1.Manifest) {
		keysEdit(k)(m)
		m.Nodes[0].Name = "renamed"
	}, n.f.node))), "not the new keys")

	oldPin := n.f.manifest.GetNodes()[0].GetTlsSpkiHash()
	mustApply(t, n.apply(propose(n.f.node, sk, n.nextManifest(keysEdit(k), n.f.node))))
	cur := n.currentManifest().GetNodes()[0]
	if !bytes.Equal(cur.GetApiPubkey(), k.GetApiPubkey()) || !bytes.Equal(cur.GetVotePubkey(), k.GetVotePubkey()) {
		t.Fatal("the manifest does not have the new keys")
	}
	var api, prev []byte
	if err := n.db.QueryRow(`SELECT n.api_pubkey, k.prev_tls_spki_hash FROM nodes n JOIN node_keys k ON k.node_id = n.id
		WHERE n.id = ?`, n1).Scan(&api, &prev); err != nil || !bytes.Equal(api, k.GetApiPubkey()) || !bytes.Equal(prev, oldPin) {
		t.Fatalf("state: %v", err)
	}
	if count(t, n.db, "key_rotations") != 0 {
		t.Error("the request is still there")
	}
	// The old key signs no more (also not the seals of the entries); the new one does.
	oldKey := n.f.node
	n.f.node = newKey
	sk2, k2, _, _ := n.newKeys(n1)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(req), nil)))
	wantReject(t, n.apply(propose(oldKey, sk2, n.nextManifest(keysEdit(k2), oldKey))), "seal")
	mustApply(t, n.apply(propose(newKey, sk2, n.nextManifest(keysEdit(k2), newKey))))
}

// TestNodeKeysRoot: with an offline root, the proposal waits; the root signs the manifest and a NodeCert of the
// new node key (ApproveNodeKeys).
func TestNodeKeysRoot(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	n1 := n.f.manifest.GetNodes()[0].GetId()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RequestNodeKeys{NodeId: n1}), nil)))
	sk, k, _, _ := n.newKeys(n1)
	m := n.nextManifest(keysEdit(k), n.f.node)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n1, raftv1.CommandType_COMMAND_TYPE_PROPOSE_NODE_KEYS,
		&raftv1.ProposeNodeKeys{Keys: sk, Manifest: m})))
	if count(t, n.db, "manifests") != 1 {
		t.Fatal("accepted without the root")
	}
	root, _ := sign.Sign(sign.PurposeManifest, m.GetBody(), n.f.root)
	cert := func(key []byte) *signv1.Signed {
		s, err := joindesc.MakeNodeCert(n.f.root, n1, key, n.m.cfg.NetworkFingerprint, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveNodeKeys{NodeId: n1, Manifest: root,
		NodeCert: cert(other.Public().Key)}), nil)), "NodeCert")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveNodeKeys{NodeId: n1, Manifest: root,
		NodeCert: cert(k.GetApiPubkey())}), nil)))
	if count(t, n.db, "node_certs") != 1 || !bytes.Equal(n.currentManifest().GetNodes()[0].GetApiPubkey(), k.GetApiPubkey()) {
		t.Fatal("not accepted with the root")
	}
}
