package fsm

import (
	"slices"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// entitlements is a SignEntitlements of the fixture node with the bodies signed by key.
func (n *adminNet) entitlements(key sign.Signer, es ...*raftv1.Entitlement) []byte {
	n.t.Helper()
	p := &raftv1.SignEntitlements{}
	for _, e := range es {
		s, err := sign.SignMessage(sign.PurposeEntitlement, e, key)
		if err != nil {
			n.t.Fatal(err)
		}
		p.Entitlements = append(p.Entitlements, s)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS, p)
}

// TestSignEntitlements (release 0.18, ADR-0052): the gate; a voter signs the content of the state, with an end within
// the validity; another content, another key or a longer end is refused; a change of the device makes the
// signature old.
func TestSignEntitlements(t *testing.T) {
	n := newAdminNet(t)
	ctx := t.Context()
	dev := n.owner.device
	content, err := statemodel.Entitlement(ctx, n.db, dev)
	if err != nil || content == nil || !content.GetOperational() || len(content.GetNetworks()) != 2 {
		t.Fatalf("the content: %v %v", content, err)
	}
	signed := func(edit func(*raftv1.Entitlement)) *raftv1.Entitlement {
		e := proto.Clone(content).(*raftv1.Entitlement)
		e.VoterId, e.TimeMs, e.ValidUntilMs = n.nodeID(), n.now, n.now+3600_000
		if edit != nil {
			edit(e)
		}
		return e
	}
	wantReject(t, n.apply(n.entitlements(n.f.node, signed(nil))), "")
	n.enableAll()
	// After the gate of release 0.24, the content has the lifetimes (S-09).
	if content, err = statemodel.Entitlement(ctx, n.db, dev); err != nil || content.GetMaxLifetimeMs() == 0 ||
		content.GetBootstrapLifetimeMs() == 0 {
		t.Fatalf("the content after the gates: %v %v", content, err)
	}
	wantReject(t, n.apply(n.entitlements(n.f.node, signed(func(e *raftv1.Entitlement) { e.Groups = append(e.Groups, "admins") }))),
		"not the content of the state")
	wantReject(t, n.apply(n.entitlements(n.f.node, signed(func(e *raftv1.Entitlement) { e.ValidUntilMs = n.now + 37*3600_000 }))), // more than 1.5 × 24 h
		"the end")
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.entitlements(other, signed(nil))), "the signature of the voter")
	wantReject(t, n.apply(n.entitlements(n.f.node, signed(func(e *raftv1.Entitlement) { e.VoterId = "nod_x" }))), "another voter")
	mustApply(t, n.apply(n.entitlements(n.f.node, signed(nil))))
	got, sigs, err := EntitlementSignatures(ctx, n.db, dev, time.UnixMilli(n.now))
	if err != nil || len(sigs) != 1 || !statemodel.SameEntitlement(got, content) {
		t.Fatalf("the signatures: %d %v", len(sigs), err)
	}
	// An older signature does not replace a newer one.
	mustApply(t, n.apply(n.entitlements(n.f.node, signed(func(e *raftv1.Entitlement) { e.TimeMs, e.ValidUntilMs = n.now-1000, n.now+1000 }))))
	if own, _ := OwnEntitlement(ctx, n.db, dev, n.nodeID()); own.GetTimeMs() != n.now {
		t.Errorf("the newest signature stays: %d", own.GetTimeMs())
	}
	// After the end, and after a change of the groups of the device, the signature does not count.
	if _, sigs, _ := EntitlementSignatures(ctx, n.db, dev, time.UnixMilli(n.now+3600_000)); len(sigs) != 0 {
		t.Error("a signature after its end")
	}
	g := n.group("ops")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{g.Id}}), nil)))
	if _, sigs, _ := EntitlementSignatures(ctx, n.db, dev, time.UnixMilli(n.now)); len(sigs) != 0 {
		t.Error("a signature of the old groups counts")
	}
}

// TestEntitlementsSwitch (release 0.18, question 179): the requirement of the entitlements is in the signed manifest;
// SetEntitlements must have exactly the switch; critical.
func TestEntitlementsSwitch(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	on := func(m *signv1.Manifest) { m.EntitlementsRequired = true }
	set := func(required bool, edit func(*signv1.Manifest)) []byte {
		return n.changeSet(n.owner, ops(&raftv1.SetEntitlements{Required: required, Manifest: n.nextManifest(edit, n.f.root)}), nil)
	}
	wantReject(t, n.apply(set(true, on)), "operation 57")
	n.enableAll()
	// Another manifest operation can not change the switch on the way.
	sreq, req := n.newNodeRequest("n2")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
			on(m)
		}, n.f.root)}), nil)), "not the current manifest")
	wantReject(t, n.apply(set(true, func(*signv1.Manifest) {})), "manifest")
	wantReject(t, n.apply(set(false, func(*signv1.Manifest) {})), "off already")
	mustApply(t, n.apply(set(true, on)))
	if !n.currentManifest().GetEntitlementsRequired() {
		t.Fatal("the manifest does not have the switch")
	}
	mustApply(t, n.apply(set(false, func(m *signv1.Manifest) { m.EntitlementsRequired = false })))
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetEntitlements{
		SetEntitlements: &raftv1.SetEntitlements{}}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
}

// TestNodeEntitlement (release 0.18, ADR-0052): the Nebula key of a node comes with its version report, behind the
// gate; then the node has an entitlement (its ID as the name, its groups), and a voter can sign it.
func TestNodeEntitlement(t *testing.T) {
	n := newAdminNet(t)
	ctx := t.Context()
	node := n.nodeID()
	key := make([]byte, 32)
	key[0] = 9
	report := func() []byte {
		return n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.18.0", Features: Features(),
			NebulaPubkey: key})
	}
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.17.0",
		Features: []string{"op/1"}, NebulaPubkey: key})))
	if e, err := statemodel.Entitlement(ctx, n.db, node); err != nil || e != nil {
		t.Fatalf("before the gate: %v %v", e, err)
	}
	mustApply(t, n.apply(report())) // opens the gate
	mustApply(t, n.apply(report()))
	e, err := statemodel.Entitlement(ctx, n.db, node)
	if err != nil || e == nil || e.GetName() != node || !e.GetOperational() || len(e.GetNetworks()) != 2 ||
		e.GetNebulaPubkey()[0] != 9 {
		t.Fatalf("the entitlement of the node: %v %v", e, err)
	}
	e.VoterId, e.TimeMs, e.ValidUntilMs = node, n.now, n.now+3600_000
	mustApply(t, n.apply(n.entitlements(n.f.node, e)))
	if _, sigs, err := EntitlementSignatures(ctx, n.db, node, time.UnixMilli(n.now)); err != nil || len(sigs) != 1 {
		t.Fatalf("the signature of the node entitlement: %d %v", len(sigs), err)
	}
}

// TestTokenAndLeaseEntitlements (release 0.18, plan 30 step 3): a valid profile token and the IP pool lease of a
// node have entitlements; a voter signs them; a user token, a revoked token and a token with an address have none.
func TestTokenAndLeaseEntitlements(t *testing.T) {
	n := newAdminNet(t)
	ctx := t.Context()
	n.enableAll()
	g := n.group("kiosks")
	prf := n.profile("kiosk", g.Id)
	tok := n.token("kiosk token", "profile", prf.Id, "auto", 0)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, prf, tok), nil)))
	e, err := statemodel.Entitlement(ctx, n.db, tok.Id)
	if err != nil || e == nil || e.GetKind() != "token" || e.GetApprovalMode() != "auto" || len(e.GetProofPubkey()) != 32 ||
		!slices.Contains(e.GetGroups(), "kiosks") || e.GetZone() != "home.internal" {
		t.Fatalf("the token entitlement: %v %v", e, err)
	}
	e.VoterId, e.TimeMs, e.ValidUntilMs = n.nodeID(), n.now, n.now+3600_000
	mustApply(t, n.apply(n.entitlements(n.f.node, e)))
	if _, sigs, _ := EntitlementSignatures(ctx, n.db, tok.Id, time.UnixMilli(n.now)); len(sigs) != 1 {
		t.Errorf("the signature of the token: %d", len(sigs))
	}
	// A user token: none.
	if e, _ := statemodel.Entitlement(ctx, n.db, n.f.payload.GetOwnerInvitation().GetId()); e != nil {
		t.Errorf("a user token: %v", e)
	}
	// A revoked token: none.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RevokeToken{TokenId: tok.Id}), nil)))
	if e, _ := statemodel.Entitlement(ctx, n.db, tok.Id); e != nil {
		t.Errorf("a revoked token: %v", e)
	}
	// The lease of the node: its host numbers.
	if _, err := n.db.Exec(`INSERT INTO ip_leases (network_id, host_number, node_id) VALUES (?, 200, ?), (?, 201, ?)`,
		n.f.payload.GetNetworkId(), n.nodeID(), n.f.payload.GetNetworkId(), n.nodeID()); err != nil {
		t.Fatal(err)
	}
	l, err := statemodel.Entitlement(ctx, n.db, statemodel.LeasePrefix+n.nodeID())
	if err != nil || l == nil || l.GetKind() != "lease" || !slices.Equal(l.GetHosts(), []uint32{200, 201}) || l.GetCidr4() == "" {
		t.Fatalf("the lease entitlement: %v %v", l, err)
	}
}
