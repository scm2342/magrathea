package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// The tests of the findings of SR-2026-12-09b (plan 30).

// lapsedOwnerNet is a network with two owners; the attestation role:owner is required, and the second owner lapsed
// at the step after its grace period.
func lapsedOwnerNet(t *testing.T) (*adminNet, party) {
	t.Helper()
	n := newAdminNet(t)
	n.enableAll()
	owner2 := n.addUser("owner2", "owner")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: owner2.user, State: "active"}), nil)))
	id := newID(t, ids.Document, n.f.now)
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole, Title: "Owners", Text: "Keep the root key.",
		Target: "role:owner", Required: true, GraceMs: 86400_000}), owner2); st != "applied" {
		t.Fatalf("the attestation: %s", st)
	}
	hash := n.docHash(id)
	n.now += 1000
	mustApply(t, n.apply(n.consent(n.owner, id, hash, "accept", n.now, nil)))
	hour := int64(3600_000)
	n.now = n.now - n.now%hour + 25*hour
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(owner2); len(r) != 0 {
		t.Fatalf("owner2 did not lapse: %v", r)
	}
	return n, owner2
}

// TestS216OwnerRuleHeldRoles: the owner rule counts the role that a user holds, also a lapsed one (S-148 again).
func TestS216OwnerRuleHeldRoles(t *testing.T) {
	n, owner2 := lapsedOwnerNet(t)
	tx := mustTx(t, n.db)
	for _, op := range append(ops(&raftv1.SetUserRoles{UserId: owner2.user}), ops(&raftv1.SetUserState{UserId: owner2.user,
		State: "disabled"})...) {
		if on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), op); err != nil || !on {
			t.Errorf("%v: an owner operation %v %v", op, on, err)
		}
	}
}

// TestS222DebugQueryActingRole: the state machine refuses a debug query of a debugger whose role lapsed (one node can
// not pass the role check of the server).
func TestS222DebugQueryActingRole(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	dave := n.addUser("dave", RoleDebugger)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: dave.user, State: "active"}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole,
		Title: "Debuggers", Text: "Read only what the case needs.", Target: "role:debugger", Required: true,
		GraceMs: 86400_000}), nil)))
	hour := int64(3600_000)
	n.now = n.now - n.now%hour + 25*hour
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(dave); len(r) != 0 {
		t.Fatalf("dave did not lapse: %v", r)
	}
	sess := n.session(func(s *signv1.Session) { s.UserId, s.DeviceId = dave.user, dave.device }, nil)
	wantReject(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), n.owner.device, "state", "", sess)),
		"not an active user with the role debugger")
}

// TestS215PutDocumentOff: PutDocument without required on a required attestation is the attestation off: critical,
// only owners, and the states of the roles end.
func TestS215PutDocumentOff(t *testing.T) {
	n, _ := lapsedOwnerNet(t)
	var id string
	if err := n.db.QueryRow(`SELECT id FROM documents WHERE type = 'role'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	off := ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeRole, Title: "Owners", Text: "Keep the root key.",
		Target: "role:owner"})
	tx := mustTx(t, n.db)
	if r := (&changeSet{net: &network{}, apply: &apply{tx: tx}}).operationsRisk(off); r != RiskCritical {
		t.Errorf("the risk: %v", r)
	}
	if on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), off[0]); err != nil || !on {
		t.Errorf("only owners: %v %v", on, err)
	}
	_ = tx.Rollback()
	// The states end (a role that four-eyes does not count: a lapsed owner can only block, plan 47 §7.1).
	m := newAdminNet(t)
	m.enableAll()
	vera := m.addUser("vera", "viewer")
	vid := newID(t, ids.Document, m.f.now)
	put := func(required bool) []byte {
		return m.changeSet(m.owner, ops(&raftv1.PutDocument{DocumentId: vid, Type: consent.TypeRole, Title: "Viewers",
			Text: "Read only.", Target: "role:viewer", Required: required, GraceMs: 86400_000}), nil)
	}
	mustApply(t, m.apply(put(true)))
	hour := int64(3600_000)
	m.now = m.now - m.now%hour + 25*hour
	mustApply(t, m.apply(m.consentStep(m.now)))
	if r := m.actingRoles(vera); len(r) != 0 {
		t.Fatalf("vera did not lapse: %v", r)
	}
	mustApply(t, m.apply(put(false)))
	if r := m.actingRoles(vera); len(r) != 1 {
		t.Fatalf("the states did not end: %v", r)
	}
}

// TestS218RequiredLater: a document that becomes required later gets its grace period from then (a role attestation)
// and its first period from then (an access review); the next step does not lapse at once.
func TestS218RequiredLater(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	vera := n.addUser("vera", "viewer")
	day, hour := int64(86400_000), int64(3600_000)
	rid, rv := newID(t, ids.Document, n.f.now), newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: rid, Type: consent.TypeRole, Title: "Viewers",
		Text: "Read only.", Target: "role:viewer", GraceMs: day}, &raftv1.PutDocument{DocumentId: rv,
		Type: consent.TypeAccessReview, Title: "Review", Target: "network", AcceptValidMs: 30 * day, GraceMs: day}), nil)))
	// 40 days later both become required.
	n.now += 40 * day
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: rid, Required: true, GraceMs: day},
		&raftv1.SetDocumentRequired{DocumentId: rv, Required: true, GraceMs: day}), nil)))
	n.now = n.now - n.now%hour + 2*hour
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(vera); len(r) != 1 {
		t.Fatalf("vera lapsed at once: %v", r)
	}
	// After the grace period of the attestation: vera lapses (she did not attest).
	n.now += 2 * day
	mustApply(t, n.apply(n.consentStep(n.now)))
	var state string
	if err := n.db.QueryRow(`SELECT state FROM role_states WHERE user_id = ?`, vera.user).Scan(&state); err != nil || state != "lapsed" {
		t.Fatalf("after the grace period: %q %v", state, err)
	}
}

// TestS217ConfirmAlone: after the lapse of a review, the only owner confirms an admin alone (no other owner or admin
// acts, so a second approver can not come).
func TestS217ConfirmAlone(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	carol := n.addUser("carol", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	day, hour := int64(86400_000), int64(3600_000)
	id := newID(t, ids.Document, n.f.now)
	if st := n.approveAll(ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeAccessReview, Title: "Review",
		Target: "network", Required: true, AcceptValidMs: 30 * day, GraceMs: day}), carol); st != "applied" {
		t.Fatalf("the review: %s", st)
	}
	n.now = n.now - n.now%hour + 32*day
	mustApply(t, n.apply(n.consentStep(n.now)))
	if r := n.actingRoles(carol); len(r) != 0 {
		t.Fatalf("carol did not lapse: %v", r)
	}
	confirm := ops(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: n.docHash(id), UserId: carol.user, Roles: []string{"admin"}})
	if st := n.approveAll(confirm); st != "applied" {
		t.Fatalf("the confirmation of the only owner: %s", st)
	}
	// Another high change still needs the second approver (carol acts again).
	if st := n.approveAll(ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"})); st != "proposed" {
		t.Fatalf("four-eyes after the confirmation: %s", st)
	}
}

// TestS219ProposerNoSecret: a proposer can not set a sealed secret (only keep_sealed, plan 43 §3.4).
func TestS219ProposerNoSecret(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"}), v2{stepUp: true})))
	id := newID(t, ids.Idp, n.f.now)
	idp := func(c *raftv1.IdpClient) []*raftv1.Operation {
		return ops(&raftv1.PutIdp{Id: id, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
			LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{c}})
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, idp(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret",
		SealedSecret: []byte("sealed-by-the-owner")}), v2{stepUp: true})))
	ci := n.newProposer("ci", netdoc.TypeIdps)
	cur, err := ExportDocument(ctx, n.db, []string{netdoc.TypeIdps})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := netdoc.Write(cur)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.proposerDoc(ci, ci.key, idp(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret",
		SealedSecret: []byte("sealed-by-the-proposer")}), doc)
	wantReject(t, n.apply(data), "a proposer does not set a secret")
	data, csID := n.proposerDoc(ci, ci.key, idp(&raftv1.IdpClient{Kind: "web", ClientId: "mg", Auth: "secret",
		KeepSealed: true}), doc)
	mustApply(t, n.apply(data))
	if n.state(csID) != "proposed" {
		t.Fatalf("keep_sealed: %s", n.state(csID))
	}
}

// TestS224CarrierNetworks: new networks of an accepted route are a new version; the route is not offered until the
// device accepts it.
func TestS224CarrierNetworks(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	lab := n.route("lab", []string{"10.1.0.0/24"}, bob.device)
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(lab, &raftv1.EnableDeviceFeature{Feature: DeviceFeatureCarrier}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeCarrier,
		Title: "Carry", Target: "network", Required: true}), nil)))
	hash, text := n.deviceDoc(consent.TypeCarrier, bob.device)
	if !strings.Contains(text, "10.1.0.0/24") {
		t.Fatalf("the text has no networks: %q", text)
	}
	mustApply(t, n.apply(n.grant(bob, bob.key, id, hash, "accept", n.now, 0)))
	if len(n.gateways("lab")) != 1 {
		t.Fatal("not offered after the acceptance")
	}
	n.now += 1000
	wide := &raftv1.PutRoute{Id: lab.Id, Name: "lab", Cidrs: []string{"10.1.0.0/16"}, Gateways: lab.Gateways}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(wide), nil)))
	if g := n.gateways("lab"); len(g) != 0 {
		t.Fatalf("the route with other networks is offered without a new acceptance: %v", g)
	}
	if h, text := n.deviceDoc(consent.TypeCarrier, bob.device); string(h) == string(hash) || !strings.Contains(text, "10.1.0.0/16") {
		t.Fatalf("no new version: %q", text)
	}
}
