package fsm

import (
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// privacyDoc puts a privacy document of the network and returns its ID.
func (n *adminNet) privacyDoc() string {
	n.t.Helper()
	id := newID(n.t, ids.Document, n.f.now)
	mustApply(n.t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypePrivacy,
		Title: "Privacy", Target: "network"}), nil)))
	return id
}

// TestPrivacyIdentityVersion (S-525, SR-2026-12-25): a change set that turns on the identity of the caller of a
// service makes a new version of the privacy notice (generator version 2, with the warning of the review: the users
// accept again), only with the gate consent/privacy-2; a node of an older release keeps the text of the version 1.
// When the gate opens, the notice gets the text of the version 2 at once.
func TestPrivacyIdentityVersion(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := newAdminNet(t)
			node := n.f.manifest.GetNodes()[0].GetId()
			features := Features()
			if !gate {
				features = slices.DeleteFunc(features, func(f string) bool { return f == featurePrivacy2 })
			}
			mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node,
				BinaryVersion: "0.53.1", Features: features})))
			doc := n.privacyDoc()
			web1, _ := n.serviceHost("web1", true)
			share := n.group("share-git")
			mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
			svc := &raftv1.PutService{Id: newID(t, ids.DeviceService, n.f.now), Name: "gitlab", HostIds: []string{web1},
				Ports: []uint32{443}, Groups: []string{share.Id}, Identity: true}
			rv, err := Preview(ctx, n.db, n.owner.user, ops(svc), n.now)
			if err != nil {
				t.Fatal(err)
			}
			warned := slices.ContainsFunc(rv.Warnings, func(w string) bool {
				return strings.Contains(w, "privacy document") && strings.Contains(w, "accept again")
			})
			if warned != gate {
				t.Errorf("the review names a new version of the privacy notice: %v, want %v (%q)", warned, gate, rv.Warnings)
			}
			mustApply(t, n.apply(n.changeSet(n.owner, ops(svc), nil)))
			d, err := DocumentByHash(ctx, n.db, doc, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := map[bool]uint32{false: 1, true: 2}[gate]
			if d.GetVersion() != want || d.GetGenerator() != want ||
				strings.Contains(d.GetText(), "identity of the caller") != gate {
				t.Fatalf("version %d, generator %d, want %d:\n%s", d.GetVersion(), d.GetGenerator(), want, d.GetText())
			}
			if gate {
				if !strings.Contains(d.GetText(), "(setting: identity of the caller, on: 1 service)") {
					t.Errorf("the line of the identity:\n%s", d.GetText())
				}
				return
			}
			// The gate opens: the notice names the identity at once (no change set is necessary).
			n.enableAll()
			d, err = DocumentByHash(ctx, n.db, doc, nil)
			if err != nil {
				t.Fatal(err)
			}
			if d.GetVersion() != 2 || d.GetGenerator() != 2 || !strings.Contains(d.GetText(), "identity of the caller") {
				t.Fatalf("after the gate: version %d, generator %d:\n%s", d.GetVersion(), d.GetGenerator(), d.GetText())
			}
		})
	}
}

// TestPrivacyIdentityK8s (S-525, SR-2026-12-25): identity= of a namespace entry of a Kubernetes cluster makes a new
// version of the privacy notice that names the namespace.
func TestPrivacyIdentityK8s(t *testing.T) {
	n := newK8sNet(t)
	doc := n.privacyDoc()
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	if d, err := DocumentByHash(ctx, n.db, doc, nil); err != nil || d.GetVersion() != 1 {
		t.Fatalf("a cluster without the identity: version %d, %v", d.GetVersion(), err)
	}
	k.Namespaces[0].Identity = []string{"gitlab*"}
	mustApply(t, n.putCluster(k))
	d, err := DocumentByHash(ctx, n.db, doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetVersion() != 2 || !strings.Contains(d.GetText(),
		"(setting: identity of the caller, on: 1 namespace of a Kubernetes cluster)") {
		t.Fatalf("version %d:\n%s", d.GetVersion(), d.GetText())
	}
}
