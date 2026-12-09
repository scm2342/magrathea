package fsm

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// dnsDoc is the plan of a document of the DNS records: the current records plus one.
func (n *adminNet) dnsDoc(name string) ([]byte, []*raftv1.Operation) {
	n.t.Helper()
	cur, err := ExportDocument(ctx, n.db, []string{netdoc.TypeDNS})
	if err != nil {
		n.t.Fatal(err)
	}
	doc := &netdoc.Document{Version: 1, Network: cur.Network, DNS: &netdoc.DNS{Records: append(cur.DNS.Records,
		netdoc.DNSRecord{Name: name, Type: "A", Value: "10.87.0.40", TTL: 300})}}
	raw, _ := netdoc.Write(doc)
	r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if err != nil {
		n.t.Fatal(err)
	}
	p, err := netdoc.Diff(&netdoc.Document{Version: 1, Network: cur.Network, DNS: cur.DNS}, doc, r)
	if err != nil {
		n.t.Fatal(err)
	}
	return raw, p.Operations
}

// TestManagedScopes (plan 43 §7, §11): in a managed object type, a direct change waits and only break-glass applies
// it; a document of the type passes; with -only, only a document of a listed proposer passes; the operation is
// critical and has an undo.
func TestManagedScopes(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		n.dnsRecord("gitlab", "A", "10.87.0.30")), nil)))
	n.enableAll()
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetManagedScopes{})); r != RiskCritical {
		t.Errorf("the risk of SetManagedScopes: %v", r)
	}
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: "users"}}}), v2{stepUp: true, effects: noPreview})), "object type")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeDNS}}}), v2{stepUp: true})))
	if u := n.lastUndo(); len(u) != 1 || len(u[0].GetSetManagedScopes().GetScopes()) != 0 {
		t.Errorf("the undo: %v", u)
	}

	// A direct change: refused at once; as a proposal it waits, and only break-glass applies it.
	direct := ops(n.dnsRecord("wiki", "A", "10.87.0.31"))
	wantReject(t, n.apply(n.changeSetV2(n.owner, direct, v2{stepUp: true})), "managed by a file")
	data, id := n.propose(n.owner, direct, v2{stepUp: true})
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" {
		t.Fatalf("the direct change: %s", n.state(id))
	}
	mustApply(t, n.apply(n.decideRoot(n.owner, id, n.f.root, nil)))
	if n.state(id) != "applied" {
		t.Fatalf("after break-glass: %s", n.state(id))
	}
	// A change of another type passes.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("misc")), v2{stepUp: true})))

	// A document of the type passes.
	doc, list := n.dnsDoc("ci")
	data, id = n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if n.state(id) != "applied" {
		t.Fatalf("a document of the managed type: %s", n.state(id))
	}

	// -only: the documents of the listed proposer.
	ci := n.newProposer("ci", netdoc.TypeDNS)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeDNS, ProposerIds: []string{ci.id}}}}), v2{stepUp: true})))
	doc, list = n.dnsDoc("docs")
	data, id = n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if n.state(id) != "proposed" {
		t.Fatalf("a document of the owner with -only: %s", n.state(id))
	}
	data, id = n.proposerDoc(ci, ci.key, list, doc)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if n.state(id) != "applied" {
		t.Fatalf("a document of the listed proposer: %s", n.state(id))
	}

	// S-235 (SR-2026-12-09b): a revoked proposer in a scope does not lock the scopes: the owner removes it or the
	// scope; a new scope with a revoked proposer is refused.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.RevokeProposer{ProposerId: ci.id}), v2{stepUp: true})))
	wantPreviewReject(t, n, n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeDNS, ProposerIds: []string{ci.id}}, {Type: netdoc.TypeGroups, ProposerIds: []string{ci.id}}}}),
		"revoked")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeDNS, ProposerIds: []string{ci.id}}, {Type: netdoc.TypeGroups}}}), v2{stepUp: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{}), v2{stepUp: true})))
}

// TestManagedDeleteGroup (S-223, SR-2026-12-09b): DeleteGroup removes the memberships of the group: with the type
// memberships managed, a direct DeleteGroup is refused (the deletion goes through a document or break-glass).
func TestManagedDeleteGroup(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	g := n.group("staff")
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(g), v2{stepUp: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeMemberships}}}), v2{stepUp: true})))
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.DeleteGroup{GroupId: g.GetId()}),
		v2{stepUp: true})), "memberships is managed by a file")
}
