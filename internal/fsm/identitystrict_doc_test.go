package fsm

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// strictPlan is the plan of the document doc against the export of the state.
func strictPlan(t *testing.T, n *adminNet, doc *netdoc.Document) *netdoc.Plan {
	t.Helper()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if err != nil {
		t.Fatal(err)
	}
	p, err := netdoc.Diff(cur, doc, r)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// strictExport is the export of the state as a document, and its text.
func strictExport(t *testing.T, n *adminNet) (*netdoc.Document, string) {
	t.Helper()
	d, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := netdoc.Write(d)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := netdoc.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return doc, string(b)
}

// TestIdentityStrictDocument (plan 77 step f): the network document has the key identityStrict of a service, an
// offer, a workload class and a namespace entry of a cluster. The export has it, the plan of the export has no
// operation, the plan of another change keeps it, and a document without the key turns it off (as the key identity).
func TestIdentityStrictDocument(t *testing.T) {
	t.Run("services", func(t *testing.T) {
		n := newAdminNet(t)
		n.enableAll()
		web1, prf := n.serviceHost("web1", true)
		share := n.group("share-git")
		svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
			Ports: []uint32{443}, Groups: []string{share.Id}, Identity: true, IdentityStrict: true}
		mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}, svc,
			&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf, Groups: []string{share.Id}, Max: 3,
				Approval: "admin", Identity: true, IdentityStrict: true}), nil)))
		doc, text := strictExport(t, n)
		if strings.Count(text, "identityStrict: true\n") != 2 {
			t.Fatalf("the export has no identityStrict of the service and the offer:\n%s", text)
		}
		if p := strictPlan(t, n, doc); len(p.Operations) != 0 {
			t.Fatalf("the plan of the export: %v", p.Lines)
		}
		s := doc.Services.Services["gitlab"]
		s.Ports = []uint32{443, 22}
		doc.Services.Services["gitlab"] = s
		doc.Services.Offers[0].Max = 4
		p := strictPlan(t, n, doc)
		if len(p.Operations) != 2 || !p.Operations[0].GetPutService().GetIdentityStrict() ||
			!p.Operations[1].GetPutServiceOffer().GetIdentityStrict() {
			t.Fatalf("the plan of a change turns identity: strict off: %v", p.Operations)
		}
		s.IdentityStrict = false
		doc.Services.Services["gitlab"] = s
		doc.Services.Offers[0].IdentityStrict = false
		p = strictPlan(t, n, doc)
		if len(p.Operations) != 2 || p.Operations[0].GetPutService().GetIdentityStrict() ||
			p.Operations[1].GetPutServiceOffer().GetIdentityStrict() {
			t.Fatalf("a document without the key: %v", p.Operations)
		}
		mustApply(t, n.apply(n.changeSetV2(n.owner, p.Operations, v2{stepUp: true})))
		if _, text := strictExport(t, n); strings.Contains(text, "identityStrict") {
			t.Errorf("the export after off:\n%s", text)
		}
	})

	t.Run("workload class", func(t *testing.T) {
		n := newWorkloadNet(t)
		w := n.class()
		w.Identity, w.IdentityStrict = true, true
		mustApply(t, n.applyV2(ops(w)))
		doc, text := strictExport(t, n.adminNet)
		if !strings.Contains(text, "    identity: true\n    identityStrict: true\n") {
			t.Fatalf("the export has no identityStrict of the class:\n%s", text)
		}
		if p := strictPlan(t, n.adminNet, doc); len(p.Operations) != 0 {
			t.Fatalf("the plan of the export: %v", p.Lines)
		}
		c := doc.Workloads["app"]
		c.MaxInstances = 3
		doc.Workloads["app"] = c
		if p := strictPlan(t, n.adminNet, doc); len(p.Operations) != 1 ||
			!p.Operations[0].GetPutWorkloadClass().GetIdentityStrict() {
			t.Fatalf("the plan of a change turns identity: strict off: %v", p.Operations)
		}
		c.IdentityStrict = false
		doc.Workloads["app"] = c
		p := strictPlan(t, n.adminNet, doc)
		if len(p.Operations) != 1 || p.Operations[0].GetPutWorkloadClass().GetIdentityStrict() {
			t.Fatalf("a document without the key: %v", p.Operations)
		}
		mustApply(t, n.applyV2(p.Operations))
		if _, text := strictExport(t, n.adminNet); strings.Contains(text, "identityStrict") {
			t.Errorf("the export after off:\n%s", text)
		}
	})

	t.Run("k8s namespace", func(t *testing.T) {
		n := newK8sNet(t)
		k := n.cluster()
		k.Namespaces[0].Identity, k.Namespaces[0].IdentityStrict = []string{"gitlab*"}, []string{"gitlab", "gitlab-db"}
		mustApply(t, n.putCluster(proto.Clone(k).(*raftv1.PutK8SCluster)))
		doc, text := strictExport(t, n.adminNet)
		if !strings.Contains(text, "        identityStrict:\n          - gitlab\n          - gitlab-db\n") {
			t.Fatalf("the export has no identityStrict of the namespace:\n%s", text)
		}
		if p := strictPlan(t, n.adminNet, doc); len(p.Operations) != 0 {
			t.Fatalf("the plan of the export: %v", p.Lines)
		}
		c := doc.K8sClusters["prod"]
		c.MaxServices = 20
		doc.K8sClusters["prod"] = c
		p := strictPlan(t, n.adminNet, doc)
		if len(p.Operations) != 1 || len(p.Operations[0].GetPutK8SCluster().GetNamespaces()) != 1 ||
			strings.Join(p.Operations[0].GetPutK8SCluster().GetNamespaces()[0].GetIdentityStrict(), ",") !=
				"gitlab,gitlab-db" {
			t.Fatalf("the plan of a change turns identity: strict off: %v", p.Operations)
		}
		ns := c.Namespaces["tools"]
		ns.IdentityStrict = nil
		c.Namespaces["tools"] = ns
		p = strictPlan(t, n.adminNet, doc)
		if len(p.Operations) != 1 || len(p.Operations[0].GetPutK8SCluster().GetNamespaces()[0].GetIdentityStrict()) != 0 {
			t.Fatalf("a document without the key: %v", p.Operations)
		}
		mustApply(t, n.applyV2(p.Operations))
		if _, text := strictExport(t, n.adminNet); strings.Contains(text, "identityStrict") {
			t.Errorf("the export after off:\n%s", text)
		}
	})
}

// TestIdentityStrictDocumentGate (plan 77 step f): while a node lacks services/identity-cert, a document with the key
// identityStrict is refused (the older node does not know the key).
func TestIdentityStrictDocumentGate(t *testing.T) {
	n := newWorkloadNet(t)
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureIdentityCert)
	n.oldNode(featureIdentityCert)
	w := n.class() // without identity: strict (the preview of the operation refuses it already)
	w.Identity = true
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := netdoc.Write(&netdoc.Document{Version: 1, Network: cur.Network, Workloads: map[string]netdoc.WorkloadClass{
		"app": {Profile: "app", Identity: true, IdentityStrict: true}}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.docProposal(n.owner, ops(w), doc, true, 3, nil)
	wantReject(t, n.apply(data), "the key identityStrict needs release 0.60")
}
