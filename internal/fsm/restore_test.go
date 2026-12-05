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
	// S-101 (SR-2026-12-04): values sealed to the credential key of before (the restore loses it): a client secret
	// of an IdP, a refresh token and the webhook.
	for _, q := range []string{
		`INSERT INTO idps (id, network_id, name, issuer, key_claim, login_claim, coupling, insecure_http, created_ms)
			SELECT 'idp_1', id, 'corp', 'https://idp.example.com', 'sub', 'email', 'account', 0, 1 FROM networks`,
		`INSERT INTO idp_clients VALUES ('idp_1', 'web', 'c1', 'secret', x'0102')`,
		`INSERT INTO idp_proofs (user_id, idp_id, client_kind, refresh_token, account_at_ms, seen_at_ms, auth_at_ms)
			VALUES ('` + n.owner.user + `', 'idp_1', 'web', x'0304', 1, 1, 1)`,
		`INSERT INTO webhooks SELECT id, '', 'all', x'05', 1, x'06' FROM networks`,
		// Plan 44 §3.1: the secret of a backup target and a change that waits; the spool target continues.
		`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms) SELECT 'bkt_1', id, 's3', 's3', x'', x'07', 'active', 1 FROM networks`,
		`INSERT INTO backup_targets (id, network_id, name, kind, config, sealed_secret, state, set_ms) SELECT 'bkt_2', id, 'spool', 'spool', x'', NULL, 'active', 1 FROM networks`,
		`INSERT INTO pending_activations SELECT id, 'backup_target', 'bkt_1', x'6201aa', NULL, 9, 'chg_1', 1 FROM networks`,
	} {
		if _, err := n.db.Exec(q); err != nil {
			t.Fatal(err)
		}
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
	var sealed int
	if err := n.db.QueryRow(`SELECT (SELECT count(*) FROM idp_clients WHERE secret IS NOT NULL) +
		(SELECT count(*) FROM idp_proofs WHERE refresh_token IS NOT NULL) + (SELECT count(*) FROM webhooks)`).Scan(&sealed); err != nil ||
		sealed != 0 {
		t.Errorf("%d values sealed to the lost credential key after the restore (S-101), %v", sealed, err)
	}
	var s3, spool string
	var pend int
	_ = n.db.QueryRow(`SELECT state || coalesce(hex(sealed_secret), '') FROM backup_targets WHERE id = 'bkt_1'`).Scan(&s3)
	_ = n.db.QueryRow(`SELECT state FROM backup_targets WHERE id = 'bkt_2'`).Scan(&spool)
	_ = n.db.QueryRow(`SELECT count(*) FROM pending_activations`).Scan(&pend)
	if s3 != "credentials-missing" || spool != "active" || pend != 0 {
		t.Errorf("the backup targets after the restore: %q %q, %d changes wait", s3, spool, pend)
	}
	if err := n.db.QueryRow(`SELECT state FROM users WHERE id = ?`, n.owner.user).Scan(&state); err != nil || state != "invited" {
		t.Errorf("owner: %s %v", state, err)
	}
	var tokens int
	if err := n.db.QueryRow(`SELECT count(*) FROM tokens WHERE id = ?`, tokID).Scan(&tokens); err != nil || tokens != 1 {
		t.Errorf("owner invitation: %d %v", tokens, err)
	}
}
