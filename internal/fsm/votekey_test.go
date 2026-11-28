package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// signManifestVote is signManifest with the signature of the vote key too (ADR-0048).
func (n *adminNet) signManifestVote(by, vote sign.Signer, signer, csID string, body []byte) []byte {
	m, _ := sign.Sign(sign.PurposeManifest, body, by)
	p := &raftv1.SignManifest{ChangeSetId: csID, Signature: m.GetSignatures()[0], TimeMs: n.now}
	if vote != nil {
		v, _ := sign.Sign(sign.PurposeManifest, body, vote)
		p.VoteSignature = v.GetSignatures()[0]
	}
	return n.nodeCommand(by, signer, raftv1.CommandType_COMMAND_TYPE_SIGN_MANIFEST, p)
}

// TestVoteKey (F11 of plan 30, ADR-0048): a new node with a vote key (behind the feature key/vote); then its
// signature of a manifest needs the vote key, and the stored manifest has both signatures.
func TestVoteKey(t *testing.T) {
	vote, _, _ := sign.GenerateEd25519()
	withVote := func(r *signv1.NodeJoinRequest) { r.VotePubkey = vote.Public().Key }

	// Without the feature: refused on each node.
	old := newAdminNet(t)
	sreq, req, _ := old.newNodeRequestWith("n2", withVote)
	wantReject(t, old.apply(old.changeSet(old.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: old.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER))}), nil)), "newer Magrathea")

	n := newAdminNet(t)
	n.enableAll()
	n1 := n.f.manifest.GetNodes()[0].GetId()
	sreq, req, key2 := n.newNodeRequestWith("n2", withVote)
	m := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER))
	data, id := n.propose(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: m}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.signManifest(n.f.node, n1, id, m.GetBody()))) // n1: no vote key
	if got := n.currentManifest().GetNodes()[1].GetVotePubkey(); string(got) != string(vote.Public().Key) {
		t.Fatal("the manifest does not have the vote key of n2")
	}
	n2 := req.GetNodeId()

	// The next manifest needs n1 and the vote key of n2.
	sreq3, req3 := n.newNodeRequest("n3")
	m3 := n.nextManifest(withNode(req3, signv1.ManifestNode_ROLE_NONVOTER))
	data, id = n.propose(n.owner, ops(&raftv1.AddNode{Request: sreq3, Role: "nonvoter", Manifest: m3}), v2{stepUp: true})
	mustApply(t, n.apply(data))
	mustApply(t, n.apply(n.signManifest(n.f.node, n1, id, m3.GetBody())))
	wantReject(t, n.apply(n.signManifestVote(key2, nil, n2, id, m3.GetBody())), "vote")
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.signManifestVote(key2, other, n2, id, m3.GetBody())), "vote")
	mustApply(t, n.apply(n.signManifestVote(key2, vote, n2, id, m3.GetBody())))
	if state := n.state(id); state != "applied" {
		t.Fatalf("state %q", state)
	}
	var raw []byte
	if err := n.db.QueryRow(`SELECT signed FROM manifests ORDER BY version DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	stored := &signv1.Signed{}
	if err := proto.Unmarshal(raw, stored); err != nil || len(stored.GetSignatures()) != 3 {
		t.Fatalf("stored manifest: %d signatures, want 3 (n1, n2, the vote key of n2): %v", len(stored.GetSignatures()), err)
	}
}
