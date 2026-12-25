package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// TestSignEntitlements (release 0.18, ADR-0052): after the gate, the voter signs the entitlement of each device
// once; again only at a change of the content.
func TestSignEntitlements(t *testing.T) {
	e := newEnv(t, 0)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	// Before the version report of the node, the command is not enabled: no signature.
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Fatalf("before the gate: %d %v", n, err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	n, err := e.srv.SignEntitlements(ctx)
	if err != nil || n != 1 {
		t.Fatalf("first round: %d %v", n, err)
	}
	if _, sigs, err := fsm.EntitlementSignatures(ctx, e.state, a.id, e.srv.cfg.Now()); err != nil || len(sigs) != 1 {
		t.Fatalf("the signatures: %d %v", len(sigs), err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Errorf("a round without a change: %d %v", n, err)
	}
	g := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "eng"}
	if res := e.changeSet(a, op(g), op(&raftv1.SetDeviceGroups{DeviceId: a.id, GroupIds: []string{g.Id}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Errorf("a round after a change of the groups: %d %v", n, err)
	}
	// The proof for the signer: the chain from version 1 and the signatures; without the switch, no wait.
	p, err := e.srv.proof(ctx, "operational", a.id)
	if err != nil || len(p.Manifests) == 0 || len(p.Entitlements) != 1 || p.SubjectID != a.id {
		t.Errorf("the proof: %+v %v", p, err)
	}
}

// TestNodeEntitlementRound (release 0.18, ADR-0052): the version report brings the Nebula key of the node into the
// state, also when this report opens the gate (then it reports again: the node calls ReportVersion only until its
// first success), and the round signs the entitlement of the node; its certificate has a proof with the signature.
func TestNodeEntitlementRound(t *testing.T) {
	e := newEnv(t, 0)
	ctx := context.Background()
	e.srv.cfg.NebulaPub = make([]byte, 32)
	e.srv.cfg.NebulaPub[0] = 7
	if err := e.srv.ReportVersion(ctx, nil); err != nil { // opens the gate, and the key behind it
		t.Fatal(err)
	}
	var stored []byte
	if err := e.state.QueryRow(`SELECT nebula_pubkey FROM nodes WHERE id = ?`, e.net.NodeID).Scan(&stored); err != nil || len(stored) != 32 || stored[0] != 7 {
		t.Fatalf("the key of the node: %x %v", stored, err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Fatalf("the round: %d %v", n, err)
	}
	p, err := e.srv.proof(ctx, "node", e.net.NodeID)
	if err != nil || len(p.Entitlements) != 1 {
		t.Errorf("the proof of the node: %+v %v", p, err)
	}
	// No third report: the state has the key.
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

// TestEntitlementOutlivesStaleness (release 0.18, ADR-0052; found by the VM test cluster): with the round of the
// voters at each step, the signatures on an entitlement are valid for at least the staleness limit of the node
// after each round. Thus a node that loses the quorum renews until its state is stale, not shorter.
func TestEntitlementOutlivesStaleness(t *testing.T) {
	e := newEnv(t, 0)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	d, err := statemodel.EntitlementValidity(ctx, e.state, a.id)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	for i := range 30 {
		if _, err := e.srv.SignEntitlements(ctx); err != nil {
			t.Fatal(err)
		}
		if _, sigs, err := fsm.EntitlementSignatures(ctx, e.state, a.id, now.Add(d)); err != nil || len(sigs) == 0 {
			t.Fatalf("step %d: no signature valid for the staleness limit %v (%v)", i, d, err)
		}
		now = now.Add(d / 10)
	}
}

// TestSignEntitlementsAfterNewVoteKey (plan 66 step h; found by the VM test k8s-services): after a rotation of the node
// keys, the stored signatures of this voter are of its old vote key, and the signer counts only the vote keys of the
// current manifest. The round signs again each entitlement whose own signature is not of the current vote key; before,
// it waited until half of the validity, and the signer refused each certificate and session until then.
func TestSignEntitlementsAfterNewVoteKey(t *testing.T) {
	e := newEnv(t, 0)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Fatalf("first round: %d %v", n, err)
	}
	// The stored signature of this node becomes one of another key (the old vote key after a rotation).
	var raw []byte
	if err := e.state.QueryRow(`SELECT signed FROM entitlement_signatures WHERE subject_id = ? AND node_id = ?`, a.id,
		e.net.NodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	s := &signv1.Signed{}
	if err := proto.Unmarshal(raw, s); err != nil {
		t.Fatal(err)
	}
	old, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	resigned, err := sign.Sign(sign.PurposeEntitlement, s.GetBody(), old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE entitlement_signatures SET signed = ? WHERE subject_id = ? AND node_id = ?`,
		mustProto(t, resigned), a.id, e.net.NodeID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Fatalf("the round after a new vote key: %d signatures (want 1), %v", n, err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Errorf("a round without a change: %d %v", n, err)
	}
}

func mustProto(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// oldVoteSignature replaces the stored signature of this node on the entitlement of the subject with one of another
// key: the old vote key after a rotation of the node keys.
func oldVoteSignature(t *testing.T, e *env, subject string) {
	t.Helper()
	var raw []byte
	if err := e.state.QueryRow(`SELECT signed FROM entitlement_signatures WHERE subject_id = ? AND node_id = ?`, subject,
		e.net.NodeID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	s := &signv1.Signed{}
	if err := proto.Unmarshal(raw, s); err != nil {
		t.Fatal(err)
	}
	old, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	resigned, err := sign.Sign(sign.PurposeEntitlement, s.GetBody(), old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE entitlement_signatures SET signed = ? WHERE subject_id = ? AND node_id = ?`,
		mustProto(t, resigned), subject, e.net.NodeID); err != nil {
		t.Fatal(err)
	}
}

// TestProofCountsOnlyCurrentVoteKeys (S-528, SR-2026-12-25): after a rotation of the node keys and before the round of
// the new vote key, the stored signature is of the old key. The signer does not count it, so proof must wait and
// answer Unavailable ("try again"), not give the old signature at once (the signer then refused with
// PermissionDenied).
func TestProofCountsOnlyCurrentVoteKeys(t *testing.T) {
	e := newEnv(t, 0)
	a := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 1 {
		t.Fatalf("first round: %d %v", n, err)
	}
	e.srv.cfg.Guarded = true
	if p, err := e.srv.proof(ctx, "operational", a.id); err != nil || len(p.Entitlements) != 1 {
		t.Fatalf("the proof with the current key: %+v %v", p, err)
	}
	oldVoteSignature(t, e, a.id)
	now := time.Now() // each read of the clock is 8 s later: the wait of 15 s ends at once
	e.srv.cfg.Now = func() time.Time { now = now.Add(8 * time.Second); return now }
	p, err := e.srv.proof(ctx, "operational", a.id)
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("the proof with only a signature of the old vote key: %+v %v, want Unavailable", p, err)
	}
}

// TestSignEntitlementsOldVoteSigner (S-528, SR-2026-12-25): between the manifest with the new vote key and the switch
// of the signer to it, the round must not submit signatures of the old key (the state machine refuses each batch, and
// the refused entries stay in the Raft log).
func TestSignEntitlementsOldVoteSigner(t *testing.T) {
	e := newEnv(t, 0)
	e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	_, old, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.VoteSigner = signer.VoteSigner(old)
	before := e.node.AppliedIndex()
	if n, err := e.srv.SignEntitlements(ctx); err != nil || n != 0 {
		t.Errorf("a round with the old vote key: %d %v, want 0 and no error", n, err)
	}
	if after := e.node.AppliedIndex(); after != before {
		t.Errorf("the round with the old vote key wrote %d entries into the Raft log", after-before)
	}
}
