package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestSetGroupDescription (plan 43 §2.2, operation 93): the description of a group can change (low); an unknown group
// is refused; the undo gives the old description back.
func TestSetGroupDescription(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	g := n.group("web")
	g.Description = "old"
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(g), v2{})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetGroupDescription{GroupId: g.Id, Description: "the web"}), v2{})))
	var d string
	_ = n.db.QueryRow(`SELECT description FROM groups WHERE id = ?`, g.Id).Scan(&d)
	if d != "the web" {
		t.Errorf("description %q", d)
	}
	var raw []byte
	_ = n.db.QueryRow(`SELECT undo FROM revisions ORDER BY number DESC LIMIT 1`).Scan(&raw)
	undo := &raftv1.OperationList{}
	if err := proto.Unmarshal(raw, undo); err != nil || len(undo.GetOperations()) != 1 ||
		undo.GetOperations()[0].GetSetGroupDescription().GetDescription() != "old" {
		t.Errorf("the undo: %v %v", undo, err)
	}
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetGroupDescription{GroupId: "grp_x", Description: "x"}),
		v2{effects: noPreview})), "no group")
}

// TestKeepSealed (plan 43 §3.4): IdpClient.keep_sealed keeps the current sealed secret of the client (the document
// has only a reference); without a current secret, or with a new secret too, it is refused.
func TestKeepSealed(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	id := newID(t, ids.Idp, n.f.now)
	put := func(c *raftv1.IdpClient, refused bool) []byte {
		o := v2{stepUp: true}
		if refused {
			o.effects = noPreview
		}
		return n.changeSetV2(n.owner, ops(&raftv1.PutIdp{Id: id, Name: "corp", Issuer: "https://idp.example.com",
			KeyClaim: "sub", LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{c}}), o)
	}
	wantReject(t, n.apply(put(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret", KeepSealed: true}, true)),
		"no sealed secret to keep")
	mustApply(t, n.apply(put(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret", SealedSecret: []byte("sealed-1")},
		false)))
	mustApply(t, n.apply(put(&raftv1.IdpClient{Kind: "web", ClientId: "mg-2", Auth: "secret", KeepSealed: true}, false)))
	var client string
	var secret []byte
	_ = n.db.QueryRow(`SELECT client_id, secret FROM idp_clients WHERE idp_id = ?`, id).Scan(&client, &secret)
	if client != "mg-2" || string(secret) != "sealed-1" {
		t.Errorf("the client %s, the secret %q", client, secret)
	}
	wantReject(t, n.apply(put(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret", KeepSealed: true,
		SealedSecret: []byte("sealed-2")}, true)), "keep_sealed")
	// S-207 (SR-2026-12-09): no secret for another issuer (the credential nodes would send it to the new endpoints).
	moved := n.changeSetV2(n.owner, ops(&raftv1.PutIdp{Id: id, Name: "corp", Issuer: "https://idp.attacker.example",
		KeyClaim: "sub", LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "web",
			ClientId: "mg-2", Auth: "secret", KeepSealed: true}}}), v2{stepUp: true, effects: noPreview})
	wantReject(t, n.apply(moved), "another issuer")
}

// noPreview is a placeholder of the effects for a change set that the state machine refuses before the effects.
var noPreview = make([]byte, 32)

// TestKeepSealedWithoutGate: while a node lacks check/config-document, keep_sealed is refused (an older node would
// drop the secret).
func TestKeepSealedWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	var old []string
	for _, f := range Features() {
		if f != featureConfigDocument {
			old = append(old, f)
		}
	}
	node := n.nodeID()
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.39.2",
		Features: old})))
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.PutIdp{Id: newID(t, ids.Idp, n.f.now), Name: "corp",
		Issuer: "https://idp.example.com", KeyClaim: "sub", LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "web", ClientId: "mg", Auth: "secret", KeepSealed: true}}}),
		v2{stepUp: true, effects: noPreview})), "release 0.40")
}
