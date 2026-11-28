package fsm

import (
	"crypto/sha256"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// restoreManifest is the edit of a restore: each old node a non-voter, the new node the only voter.
func restoreManifest(req *signv1.NodeJoinRequest) func(*signv1.Manifest) {
	return func(m *signv1.Manifest) {
		for _, n := range m.GetNodes() {
			n.Role = signv1.ManifestNode_ROLE_NONVOTER
		}
		withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
	}
}

// TestRestoreCluster (ADR-0046, ADR-0050): RecoverCluster version 2 makes a new node the only voter, with the
// manifest signed by the offline root; the credentials go, the local users are invited, and the owner gets a new
// invitation.
func TestRestoreCluster(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	sreq, req, key := n.newNodeRequestKey("n9")
	hash := sha256.Sum256([]byte("the new owner invitation"))
	tokID, _ := ids.New(ids.Token, time.Now())
	inv := &raftv1.CreateToken{Id: tokID, Hash: hash[:], Kind: "user", UserId: n.owner.user, MaxUses: 1,
		ApprovalMode: "auto", ExpiresMs: n.now + time.Hour.Milliseconds()}
	restore := func(by sign.Signer, signer string, m *signv1.Signed, r *signv1.Signed) []byte {
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecoverCluster{Manifest: m, JoinRequest: r,
			OwnerInvitation: inv}, by)
		env := &raftv1.Envelope{Version: 2, Type: raftv1.CommandType_COMMAND_TYPE_RECOVER_CLUSTER, Payload: s.Body,
			Signer: signer, Signatures: s.Signatures}
		n.seals++
		return sealEnvelope(t, env, signer, n.now+n.seals, by)
	}
	good := n.nextManifest(restoreManifest(req), n.f.root)
	// Refused: the manifest signed by the node, not the root; another edit; the seal of another key.
	wantReject(t, n.apply(restore(key, req.GetNodeId(), n.nextManifest(restoreManifest(req), key), sreq)), "manifest")
	wantReject(t, n.apply(restore(key, req.GetNodeId(), n.nextManifest(func(m *signv1.Manifest) {
		restoreManifest(req)(m)
		m.Nodes[0].Role = signv1.ManifestNode_ROLE_VOTER
	}, n.f.root), sreq)), "manifest")
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(restore(other, req.GetNodeId(), good, sreq)), "seal")

	mustApply(t, n.apply(restore(key, req.GetNodeId(), good, sreq)))
	var role, state string
	if err := n.db.QueryRow(`SELECT role, state FROM nodes WHERE id = ?`, req.GetNodeId()).Scan(&role, &state); err != nil ||
		role != "voter" || state != "active" {
		t.Fatalf("new node: %s %s %v", role, state, err)
	}
	if err := n.db.QueryRow(`SELECT role FROM nodes WHERE id = ?`, n.f.manifest.GetNodes()[0].GetId()).Scan(&role); err != nil ||
		role != "nonvoter" {
		t.Fatalf("old node: %s %v", role, err)
	}
	if c := count(t, n.db, "credentials"); c != 0 {
		t.Errorf("%d credential records after the restore", c)
	}
	if err := n.db.QueryRow(`SELECT state FROM users WHERE id = ?`, n.owner.user).Scan(&state); err != nil || state != "invited" {
		t.Errorf("owner: %s %v", state, err)
	}
	var tokens int
	if err := n.db.QueryRow(`SELECT count(*) FROM tokens WHERE id = ?`, tokID).Scan(&tokens); err != nil || tokens != 1 {
		t.Errorf("owner invitation: %d %v", tokens, err)
	}
}
