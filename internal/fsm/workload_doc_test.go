package fsm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestWorkloadDocument (plan 73 §12): the network document has the type workloadClasses (the profile by name, the
// defaults left out, no tokens); the plan of a changed document changes and adds classes, a proposal of the document
// applies, and the removal of a class is a deletion.
func TestWorkloadDocument(t *testing.T) {
	n := newWorkloadNet(t)
	if all, err := ExportDocument(ctx, n.db, nil); err != nil || all.Workloads != nil {
		t.Fatalf("the export without classes: %v %v", all.Workloads, err)
	}
	w := n.class()
	w.Identity, w.TokenLifetimeMs = true, time.Hour.Milliseconds()
	mustApply(t, n.applyV2(ops(w)))
	mustApply(t, n.applyV2(ops(n.classToken(w.Id, "wl-secret", 1))))
	g2 := n.group("app2")
	p2 := n.profile("app2", g2.Id)
	p2.Flags, p2.StrictOutbound = nil, true
	mustApply(t, n.applyV2(ops(g2, p2)))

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
	want := "workloadClasses:\n  app:\n    profile: app\n    tokenLifetime: 1h\n    identity: true\n"
	if !strings.Contains(string(b), want) {
		t.Errorf("the export has no %q:\n%s", want, b)
	}
	if strings.Contains(string(b), "maxInstances") || strings.Contains(string(b), "wlt_") {
		t.Errorf("the export has a default or a token:\n%s", b)
	}
	if p := plan(export()); len(p.Operations) != 0 {
		t.Fatalf("the plan of the export: %v", p.Lines)
	}

	// A change of app and a new class app2: a proposal of the document applies.
	doc, err := netdoc.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	doc.Workloads["app"] = netdoc.WorkloadClass{Profile: "app", MaxInstances: 3}
	doc.Workloads["app2"] = netdoc.WorkloadClass{Profile: "app2"}
	p := plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "~ workload class app\n+ workload class app2" || p.Deletions != 0 {
		t.Fatalf("the plan of a change: %v", p.Lines)
	}
	if put := p.Operations[0].GetPutWorkloadClass(); put.GetId() != w.Id || put.GetMaxInstances() != 3 ||
		put.GetTokenLifetimeMs() != 0 || put.GetIdentity() {
		t.Errorf("the change of app: %v", put)
	}
	for _, o := range p.Operations {
		if docType(o) != netdoc.TypeWorkloads {
			t.Errorf("the object type of %v", o)
		}
	}
	canon, _ := netdoc.Write(doc)
	full, _ := netdoc.Write(&netdoc.Document{Version: 1, Network: doc.Network, Workloads: doc.Workloads})
	data, id := n.docProposal(n.owner, p.Operations, full, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if got, _ := netdoc.Write(export()); !bytes.Equal(canon, got) {
		t.Errorf("the state after the plan is not the document:\n%s\n---\n%s", canon, got)
	}

	// Errors of the plan: an unknown profile, a changed profile, an unknown cluster.
	for _, c := range []struct {
		edit func(*netdoc.Document)
		want string
	}{
		{func(d *netdoc.Document) { d.Workloads["x"] = netdoc.WorkloadClass{Profile: "nope"} }, "no profile"},
		{func(d *netdoc.Document) { d.Workloads["app"] = netdoc.WorkloadClass{Profile: "app2"} }, "does not change"},
		{func(d *netdoc.Document) {
			d.Workloads["app"] = netdoc.WorkloadClass{Profile: "app", Kubernetes: &netdoc.WorkloadK8s{Cluster: "c",
				Namespace: "ns", ServiceAccount: "sa", ServiceAccountUID: "u"}}
		}, "no k8s cluster"},
	} {
		bad, _ := netdoc.Parse(canon)
		c.edit(bad)
		r, _ := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
		if _, err := netdoc.Diff(export(), bad, r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.want, err)
		}
	}

	// The removal of app2 is a deletion.
	delete(doc.Workloads, "app2")
	p = plan(doc)
	if got := strings.Join(p.Lines, "\n"); got != "- workload class app2 (it revokes its instances)" || p.Deletions != 1 {
		t.Fatalf("the plan of the removal: %v", p.Lines)
	}
	mustApply(t, n.applyV2(p.Operations))
	if n.count(`SELECT count(*) FROM workload_classes`) != 1 {
		t.Error("the class app2 is in the state")
	}
}

// TestWorkloadDocumentGate (plan 73 §12): while a node lacks config/document-workload, a document with the type
// workloadClasses is refused.
func TestWorkloadDocumentGate(t *testing.T) {
	n := newAdminNet(t) // the gates are a ratchet: the old node comes before enableAll
	var old []string
	for _, f := range Features() {
		if f != featureDocWorkload {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.57.0", Features: old})))
	n.enableAll()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := "# no rule\n"
	doc, err := netdoc.Write(&netdoc.Document{Version: 1, Network: cur.Network, Policy: &policy,
		Workloads: map[string]netdoc.WorkloadClass{}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.docProposal(n.owner, ops(&raftv1.SetPolicy{Text: policy}), doc, true, 3, nil)
	wantReject(t, n.apply(data), "release 0.58")
}
