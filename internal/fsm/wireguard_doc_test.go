package fsm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestWireGuardDocument (plan 58 §6, plan 43): the network document has the type wireguard (the ranges, the gate, the
// bridges and the offers by name, the defaults left out, no peers); the plan of a changed document changes a bridge
// and an offer, and removes them (deletions); the export of all types has no type wireguard while the network does not
// use it.
func TestWireGuardDocument(t *testing.T) {
	n := &k8sNet{adminNet: newAdminNet(t), pubs: map[string]string{}}
	n.enableAll()
	day := int64(24 * time.Hour / time.Millisecond)
	if all, err := ExportDocument(ctx, n.db, nil); err != nil || all.WireGuard != nil {
		t.Fatalf("the export without WireGuard: %v %v", all.WireGuard, err)
	}
	g := &raftv1.CreateGroup{Id: newID(t, ids.Group, n.f.now), Name: "family"}
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g,
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home,
		&raftv1.SetWireGuardOffer{TargetKind: "group", TargetId: g.Id, BridgeIds: []string{home.Id}, Groups: "none",
			Approval: "admin"}), nil)))
	export := func() *netdoc.Document {
		t.Helper()
		d, err := ExportDocument(ctx, n.db, nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	plan := func(doc *netdoc.Document) *netdoc.Plan {
		t.Helper()
		r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
		if err != nil {
			t.Fatal(err)
		}
		p, err := netdoc.Diff(export(), doc, r)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	b, err := netdoc.Write(export())
	if err != nil {
		t.Fatal(err)
	}
	want := "wireguard:\n  ranges:\n    ipv4: 10.99.0.0/16\n    ipv6: fd99::/48\n  maxLifetime: 30d\n  bridges:\n" +
		"    home:\n      device: owner-laptop\n      endpoint: vpn.example.org:51820\n  offers:\n    - group: family\n" +
		"      bridges:\n        - home\n"
	if !strings.HasSuffix(string(b), want) {
		t.Errorf("the export has no %q:\n%s", want, b)
	}
	if p := plan(export()); len(p.Operations) != 0 {
		t.Fatalf("the plan of the export: %v", p.Lines)
	}
	// A change: the quota, the DNS forward of the bridge, an offer without an approval, a second bridge is not
	// possible on the same device; a server node is not in this test.
	doc, err := netdoc.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	five := int32(5)
	doc.WireGuard.PeersPerUser = &five
	br := doc.WireGuard.Bridges["home"]
	br.DNSForward = true
	doc.WireGuard.Bridges["home"] = br
	doc.WireGuard.Offers[0].Approval = "none"
	p := plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "~ WireGuard gate\n~ WireGuard bridge home\n~ WireGuard offer of the group family" ||
		p.Deletions != 0 {
		t.Fatalf("the plan of a change: %v", p.Lines)
	}
	mustApply(t, n.applyV2(p.Operations))
	canon, _ := netdoc.Write(doc)
	if got, _ := netdoc.Write(export()); !bytes.Equal(canon, got) {
		t.Errorf("the state after the plan is not the document:\n%s\n---\n%s", canon, got)
	}
	if p := plan(doc); len(p.Operations) != 0 {
		t.Errorf("a second plan: %v", p.Lines)
	}
	// An unknown bridge in an offer is an error of the plan.
	bad, _ := netdoc.Parse(canon)
	bad.WireGuard.Offers[0].Bridges = []string{"nope"}
	r, _ := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if _, err := netdoc.Diff(export(), bad, r); err == nil || !strings.Contains(err.Error(), "no WireGuard bridge") {
		t.Errorf("an unknown bridge: %v", err)
	}
	// The removal of the offer and of the bridge, and the gate off: two deletions; the offer goes before the bridge.
	doc.WireGuard.Offers, doc.WireGuard.Bridges, doc.WireGuard.MaxLifetime = nil, nil, 0
	p = plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "~ WireGuard gate off\n- WireGuard offer of the group family\n- WireGuard bridge home" ||
		p.Deletions != 2 {
		t.Fatalf("the plan of the removal: %v", p.Lines)
	}
	mustApply(t, n.applyV2(p.Operations))
	if d, _ := ExportDocument(ctx, n.db, []string{netdoc.TypeWireGuard}); d.WireGuard == nil ||
		len(d.WireGuard.Bridges) != 0 || d.WireGuard.Ranges == nil {
		t.Errorf("the export of the type: %v", d.WireGuard)
	}
	for _, o := range p.Operations {
		if docType(o) != netdoc.TypeWireGuard {
			t.Errorf("the object type of %v", o)
		}
	}
}

// TestWireGuardDocumentGate (plan 58 §6): while a node lacks config/document-wireguard, a document, a proposer and a
// managed scope with the type wireguard are refused (the older node does not know the type).
func TestWireGuardDocumentGate(t *testing.T) {
	n := newAdminNet(t) // the gates are a ratchet: the old node comes before enableAll
	var old []string
	for _, f := range Features() {
		if f != featureDocWireGuard {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.49.0", Features: old})))
	n.enableAll()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := "# no rule\n"
	doc, err := netdoc.Write(&netdoc.Document{Version: 1, Network: cur.Network, Policy: &policy,
		WireGuard: &netdoc.WireGuard{}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.docProposal(n.owner, ops(&raftv1.SetPolicy{Text: policy}), doc, true, 3, nil)
	wantReject(t, n.apply(data), "release 0.50")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.CreateProposer{Id: newID(t, ids.Proposer, n.f.now),
		Name: "ci", PublicKey: pub, Types: []string{netdoc.TypeWireGuard}, ExpiresMs: n.now + 3600_000}),
		v2{stepUp: true, effects: noPreview})), "release 0.50")
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeWireGuard}}}), v2{stepUp: true, effects: noPreview})), "release 0.50")
}
