package fsm

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// nodeCommand is a command of the node signer, sealed by that node (a node submits only its own commands).
func (n *adminNet) nodeCommand(by sign.Signer, signer string, t raftv1.CommandType, p proto.Message) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, by)
	env := &raftv1.Envelope{Version: 1, Type: t, Payload: s.Body, Signer: signer, Signatures: s.Signatures}
	n.seals++
	return sealEnvelope(n.t, env, signer, n.now+n.seals, by)
}

func (n *adminNet) newCA(name string, life time.Duration, at time.Time) []byte {
	n.t.Helper()
	ca, err := pki.NewCA(name, life, at)
	if err != nil {
		n.t.Fatal(err)
	}
	pem, _ := ca.Cert.MarshalPEM()
	return pem
}

// rotation is the edit of a rotation of the node id to the new CA (ADR-0047).
func rotation(id string, next []byte) func(*signv1.Manifest) {
	return func(m *signv1.Manifest) {
		for _, x := range m.GetNodes() {
			if x.GetId() == id {
				if len(x.GetNextCaCertificate()) > 0 {
					x.CaCertificate = x.GetNextCaCertificate()
				}
				x.NextCaCertificate = next
			}
		}
	}
}

func (n *adminNet) caStates(node string) map[string]int {
	rows, err := n.db.Query(`SELECT state, count(*) FROM node_cas WHERE node_id = ? GROUP BY state`, node)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var c int
		_ = rows.Scan(&s, &c)
		out[s] = c
	}
	return out
}

// TestCARotation (F11 of plan 30, ADR-0047): a node proposes its next CA; without an offline root, the voters sign
// it; the CA that leaves the manifest must have expired.
func TestCARotation(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	n1 := n.f.manifest.GetNodes()[0].GetId()
	// A second voter, so that the proposal needs a signature of another voter.
	sreq, req, key2 := n.newNodeRequestKey("n2")
	m := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER))
	data, id := n.propose(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.signManifest(n.f.node, n1, id, m.GetBody())))
	n2 := req.GetNodeId()
	propose := func(by sign.Signer, signer string, next []byte, m *signv1.Signed) []byte {
		return n.nodeCommand(by, signer, raftv1.CommandType_COMMAND_TYPE_PROPOSE_CA_ROTATION,
			&raftv1.ProposeCARotation{NextCaCertificate: next, Manifest: m})
	}
	signRot := func(by sign.Signer, signer, node string, body []byte) []byte {
		sig, _ := sign.Sign(sign.PurposeManifest, body, by)
		return n.nodeCommand(by, signer, raftv1.CommandType_COMMAND_TYPE_SIGN_CA_ROTATION,
			&raftv1.SignCARotation{NodeId: node, Signature: sig.GetSignatures()[0]})
	}

	ca2 := n.newCA("n1", 2*365*24*time.Hour, n.f.now)
	// Refused: another edit too; the manifest of another node; not a CA.
	wantReject(t, n.apply(propose(n.f.node, n1, ca2, n.nextManifest(func(m *signv1.Manifest) {
		rotation(n1, ca2)(m)
		m.Nodes[0].Name = "renamed"
	}, n.f.node))), "not the rotation")
	wantReject(t, n.apply(propose(key2, n2, ca2, n.nextManifest(rotation(n1, ca2), key2))), "not the rotation")
	wantReject(t, n.apply(propose(n.f.node, n1, []byte("no CA"), n.nextManifest(rotation(n1, []byte("no CA")), n.f.node))), "CA")

	m2 := n.nextManifest(rotation(n1, ca2), n.f.node)
	mustApply(t, n.apply(propose(n.f.node, n1, ca2, m2)))
	if count(t, n.db, "ca_rotations") != 1 || count(t, n.db, "manifests") != 2 {
		t.Fatal("not a waiting proposal")
	}
	wantReject(t, n.apply(signRot(key2, n2, n1, []byte("other"))), "signature")
	wantReject(t, n.apply(signRot(key2, n2, n2, m2.GetBody())), "no proposed rotation")
	mustApply(t, n.apply(signRot(key2, n2, n1, m2.GetBody())))
	if count(t, n.db, "ca_rotations") != 0 || count(t, n.db, "manifests") != 3 {
		t.Fatal("not accepted with the signatures of both voters")
	}
	if got := n.currentManifest().GetNodes()[0]; string(got.GetNextCaCertificate()) != string(ca2) ||
		string(got.GetCaCertificate()) != string(n.f.caPEM) {
		t.Fatal("the manifest does not have the next CA")
	}
	var since int64
	if err := n.db.QueryRow(`SELECT since_ms FROM node_cas WHERE certificate = ?`, ca2).Scan(&since); err != nil || since <= 0 {
		t.Fatalf("since_ms %d %v", since, err)
	}
	if st := n.caStates(n1); st["active"] != 2 {
		t.Errorf("CA states %v", st)
	}

	// The next rotation: the first CA leaves the manifest only after its end (365 days in the fixture).
	ca3 := n.newCA("n1", 2*365*24*time.Hour, n.f.now)
	wantReject(t, n.apply(propose(n.f.node, n1, ca3, n.nextManifest(rotation(n1, ca3), n.f.node))), "has not expired")
	n.now += (366 * 24 * time.Hour).Milliseconds()
	m3 := n.nextManifest(rotation(n1, ca3), n.f.node, key2)
	mustApply(t, n.apply(propose(n.f.node, n1, ca3, m3)))
	if got := n.currentManifest().GetNodes()[0]; string(got.GetCaCertificate()) != string(ca2) ||
		string(got.GetNextCaCertificate()) != string(ca3) {
		t.Fatal("the second rotation is not in the manifest")
	}
	if st := n.caStates(n1); st["active"] != 2 || st["removed"] != 1 {
		t.Errorf("CA states after the second rotation %v", st)
	}
}

// TestCARotationRoot: with an offline root, the voters can not sign; the root signs it in a change set
// (ApproveCARotation, risk high).
func TestCARotationRoot(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	n1 := n.f.manifest.GetNodes()[0].GetId()
	ca2 := n.newCA("n1", 2*365*24*time.Hour, n.f.now)
	m2 := n.nextManifest(rotation(n1, ca2), n.f.node)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n1, raftv1.CommandType_COMMAND_TYPE_PROPOSE_CA_ROTATION,
		&raftv1.ProposeCARotation{NextCaCertificate: ca2, Manifest: m2})))
	if count(t, n.db, "ca_rotations") != 1 {
		t.Fatal("no waiting proposal")
	}
	sig, _ := sign.Sign(sign.PurposeManifest, m2.GetBody(), n.f.node)
	wantReject(t, n.apply(n.nodeCommand(n.f.node, n1, raftv1.CommandType_COMMAND_TYPE_SIGN_CA_ROTATION,
		&raftv1.SignCARotation{NodeId: n1, Signature: sig.GetSignatures()[0]})), "offline root")
	other := n.nextManifest(rotation(n1, n.newCA("n1", 365*24*time.Hour, n.f.now)), n.f.root)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveCARotation{NodeId: n1, Manifest: other}), nil)),
		"not the proposed")
	root, _ := sign.Sign(sign.PurposeManifest, m2.GetBody(), n.f.root)
	op := &raftv1.ApproveCARotation{NodeId: n1, Manifest: root}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(op), nil)))
	if count(t, n.db, "ca_rotations") != 0 || string(n.currentManifest().GetNodes()[0].GetNextCaCertificate()) != string(ca2) {
		t.Fatal("not accepted with the root")
	}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_ApproveCaRotation{
		ApproveCaRotation: op}}}); r != RiskHigh {
		t.Errorf("risk %v", r)
	}
}
