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

// TestServicesDocument (plan 61 §10, plan 43): the network document has the type services (the gate, the services of
// the admins and the offers, by name; not the services that devices publish); the plan of a changed document changes
// and adds services and offers, and a proposal of the document applies; the removal of all of them turns the gate off
// after the services and leaves the service of a device as it is.
func TestServicesDocument(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	if all, err := ExportDocument(ctx, n.db, nil); err != nil || all.Services != nil {
		t.Fatalf("the export without services: %v %v", all.Services, err)
	}
	web1, prf := n.serviceHost("web1", true)
	n.serviceHost("web2", true)
	var prfName string
	if err := n.db.QueryRow(`SELECT name FROM profiles WHERE id = ?`, prf).Scan(&prfName); err != nil {
		t.Fatal(err)
	}
	share, team := n.group("share-git"), n.group("team")
	svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
		Ports: []uint32{443}, Groups: []string{share.Id}, ZoneNames: []string{"git"}}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(share, team, &raftv1.SetDeviceServices{Mode: ServicesProfiles}, svc,
		&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{share.Id}, Max: 3,
			Approval: "admin", ZoneNames: []string{"web*"}},
		&raftv1.PutServiceOffer{TargetKind: "group", TargetId: team.Id, Own: true, Max: 2,
			LifetimeMs: (8 * time.Hour).Milliseconds(), Approval: "none"}), nil)))
	// A service that a device published: not in the document, and a document does not change it.
	n.exec(`INSERT INTO services (id, network_id, name, source, ports, state, created_ms) SELECT ?, id, 'blog',
		'device', '80', 'active', 1 FROM networks`, newID(t, ids.DeviceService, n.f.now))

	export := func() *netdoc.Document {
		t.Helper()
		d, err := ExportDocument(ctx, n.db, nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	resolver := func() *DocResolver {
		t.Helper()
		r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	plan := func(doc *netdoc.Document) *netdoc.Plan {
		t.Helper()
		p, err := netdoc.Diff(export(), doc, resolver())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	b, err := netdoc.Write(export())
	if err != nil {
		t.Fatal(err)
	}
	want := "services:\n  gate: profiles\n  services:\n    gitlab:\n      hosts:\n        - web1\n      ports:\n" +
		"        - 443\n      groups:\n        - share-git\n      zoneNames:\n        - git\n  offers:\n" +
		"    - group: team\n      own: true\n      max: 2\n      lifetime: 8h\n      approval: none\n" +
		"    - profile: " + prfName + "\n      groups:\n        - share-git\n      max: 3\n      zoneNames:\n" +
		"        - web*\n"
	if !strings.HasSuffix(string(b), want) {
		t.Errorf("the export has no %q:\n%s", want, b)
	}
	if strings.Contains(string(b), "blog") {
		t.Errorf("the export has the service of a device:\n%s", b)
	}
	if p := plan(export()); len(p.Operations) != 0 {
		t.Fatalf("the plan of the export: %v", p.Lines)
	}

	// A change: a second host and port of gitlab, a new service, a larger quota of the group offer. A proposal of the
	// document applies (the state after it is the document).
	doc, err := netdoc.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	doc.Services.Services["gitlab"] = netdoc.Service{Hosts: []string{"web2", "web1"}, Ports: []uint32{443, 22},
		Groups: []string{"share-git"}, ZoneNames: []string{"git"}}
	doc.Services.Services["wiki"] = netdoc.Service{Hosts: []string{"web2"}, Ports: []uint32{80}}
	doc.Services.Offers[0].Max = 3
	p := plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "~ service gitlab\n+ service wiki\n~ service offer of the group team" ||
		p.Deletions != 0 {
		t.Fatalf("the plan of a change: %v", p.Lines)
	}
	if put := p.Operations[1].GetPutService(); !strings.HasPrefix(put.GetId(), ids.DeviceService+"_") {
		t.Errorf("the ID of a new service: %v", put)
	}
	canon, _ := netdoc.Write(doc)
	full, _ := netdoc.Write(&netdoc.Document{Version: 1, Network: doc.Network, Services: doc.Services})
	data, id := n.docProposal(n.owner, p.Operations, full, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if got, _ := netdoc.Write(export()); !bytes.Equal(canon, got) {
		t.Errorf("the state after the plan is not the document:\n%s\n---\n%s", canon, got)
	}
	if p := plan(doc); len(p.Operations) != 0 {
		t.Errorf("a second plan: %v", p.Lines)
	}
	for _, o := range p.Operations {
		if docType(o) != netdoc.TypeServices {
			t.Errorf("the object type of %v", o)
		}
	}

	// Unknown names are errors of the plan.
	for _, c := range []struct {
		edit func(*netdoc.Document)
		want string
	}{
		{func(d *netdoc.Document) {
			d.Services.Services["x"] = netdoc.Service{Hosts: []string{"nope"}, Ports: []uint32{1}}
		},
			"no device"},
		{func(d *netdoc.Document) { d.Services.Offers[1].Groups = []string{"nope"} }, "no group"},
	} {
		bad, _ := netdoc.Parse(canon)
		c.edit(bad)
		if _, err := netdoc.Diff(export(), bad, resolver()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
	}

	// The removal of all services and offers, and the gate off: the services go first, the gate goes off after
	// them, the offers go last. The service of the device stays.
	doc.Services = &netdoc.Services{}
	p = plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "- service gitlab (it ends its identities)\n"+
		"- service wiki (it ends its identities)\n~ services gate off\n- service offer of the group team\n"+
		"- service offer of the profile "+prfName || p.Deletions != 4 {
		t.Fatalf("the plan of the removal: %v", p.Lines)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, p.Operations, v2{stepUp: true})))
	if d, _ := ExportDocument(ctx, n.db, []string{netdoc.TypeServices}); d.Services == nil ||
		len(d.Services.Services) != 0 || len(d.Services.Offers) != 0 || d.Services.Gate != "" {
		t.Errorf("the export of the type: %+v", d.Services)
	}
	var state string
	if err := n.db.QueryRow(`SELECT state FROM services WHERE name = 'blog'`).Scan(&state); err != nil ||
		state != "active" {
		t.Errorf("the service of the device: %q %v", state, err)
	}

	// With the gate off, a new service is an error of the plan; with the gate on in the same document, the gate comes
	// first.
	doc.Services.Services = map[string]netdoc.Service{"wiki": {Hosts: []string{"web2"}, Ports: []uint32{80}}}
	if _, err := netdoc.Diff(export(), doc, resolver()); err == nil || !strings.Contains(err.Error(), "the gate is off") {
		t.Errorf("a service with the gate off: %v", err)
	}
	doc.Services.Gate = ServicesAll
	if p := plan(doc); strings.Join(p.Lines, "\n") != "~ services gate all\n+ service wiki" {
		t.Errorf("the gate on and a service: %v", p.Lines)
	}
}

// TestServicesDocumentGate (plan 61 §10): while a node lacks config/document-services, a document, a proposer and a
// managed scope with the type services are refused (the older node does not know the type).
func TestServicesDocumentGate(t *testing.T) {
	n := newAdminNet(t) // the gates are a ratchet: the old node comes before enableAll
	var old []string
	for _, f := range Features() {
		if f != featureDocServices {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.50.0", Features: old})))
	n.enableAll()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := "# no rule\n"
	doc, err := netdoc.Write(&netdoc.Document{Version: 1, Network: cur.Network, Policy: &policy,
		Services: &netdoc.Services{}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.docProposal(n.owner, ops(&raftv1.SetPolicy{Text: policy}), doc, true, 3, nil)
	wantReject(t, n.apply(data), "release 0.51")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.CreateProposer{Id: newID(t, ids.Proposer, n.f.now),
		Name: "ci", PublicKey: pub, Types: []string{netdoc.TypeServices}, ExpiresMs: n.now + 3600_000}),
		v2{stepUp: true, effects: noPreview})), "release 0.51")
	wantReject(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetManagedScopes{Scopes: []*raftv1.ManagedScope{
		{Type: netdoc.TypeServices}}}), v2{stepUp: true, effects: noPreview})), "release 0.51")
}
