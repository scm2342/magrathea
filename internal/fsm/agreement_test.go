package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// currentManifest returns the newest manifest of the state.
func (n *adminNet) currentManifest() *signv1.Manifest {
	n.t.Helper()
	var raw []byte
	if err := n.db.QueryRow(`SELECT signed FROM manifests ORDER BY version DESC LIMIT 1`).Scan(&raw); err != nil {
		n.t.Fatal(err)
	}
	s, m := &signv1.Signed{}, &signv1.Manifest{}
	if err := proto.Unmarshal(raw, s); err != nil {
		n.t.Fatal(err)
	}
	if err := proto.Unmarshal(s.GetBody(), m); err != nil {
		n.t.Fatal(err)
	}
	return m
}

// TestConfigAgreementSwitch (ADR-0043, question 148): the switch of the agreement is in the signed manifest; only
// SetConfigAgreement changes it, and another manifest operation can not change it on the way.
func TestConfigAgreementSwitch(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	off := func(m *signv1.Manifest) { m.ConfigAgreementOff = true }

	// AddNode with a manifest that also turns the agreement off: refused.
	sreq, req := n.newNodeRequest("n2")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
			off(m)
		}, n.f.root)}), nil)), "not the current manifest")

	// SetConfigAgreement: the manifest must have exactly the switch.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetConfigAgreement{Enabled: false,
		Manifest: n.nextManifest(func(*signv1.Manifest) {}, n.f.root)}), nil)), "manifest")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetConfigAgreement{Enabled: false,
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			off(m)
			m.Nodes[0].Name = "renamed"
		}, n.f.root)}), nil)), "manifest")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetConfigAgreement{Enabled: true,
		Manifest: n.nextManifest(func(*signv1.Manifest) {}, n.f.root)}), nil)), "on already")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetConfigAgreement{Enabled: false,
		Manifest: n.nextManifest(off, n.f.root)}), nil)))
	if !n.currentManifest().GetConfigAgreementOff() {
		t.Fatal("the manifest does not have the switch")
	}
	// On again.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetConfigAgreement{Enabled: true,
		Manifest: n.nextManifest(func(m *signv1.Manifest) { m.ConfigAgreementOff = false }, n.f.root)}), nil)))
	if n.currentManifest().GetConfigAgreementOff() {
		t.Error("still off")
	}
	// The risk class is critical.
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetConfigAgreement{
		SetConfigAgreement: &raftv1.SetConfigAgreement{}}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
}
