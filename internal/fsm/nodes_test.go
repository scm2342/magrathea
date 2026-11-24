package fsm

import (
	"crypto/rand"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// newNodeRequest returns the signed request of a new server node.
func (n *adminNet) newNodeRequest(name string) (*signv1.Signed, *signv1.NodeJoinRequest) {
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
		ApiEndpoints: []string{"https://192.0.2.2:4242"}, CreatedMs: n.now}
	s, err := sign.SignMessage(sign.PurposeNodeJoin, req, key)
	if err != nil {
		t.Fatal(err)
	}
	return s, req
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
			Endpoints: req.GetEndpoints(), ApiEndpoints: req.GetApiEndpoints()})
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

// TestAddNodeWithoutRoot: without an offline root, the voters sign the manifest (one voter: the node).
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
