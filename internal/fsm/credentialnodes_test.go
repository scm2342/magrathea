package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestCredentialNodes (S-10, release 0.26, ADR-0058): SetCredentialNodes writes the credential nodes into the
// manifest, behind its gate; another manifest operation can not turn credential_roles on; after it, a new voter is a
// credential node in the manifest, SetNodeCredentials is refused, and the list changes the state.
func TestCredentialNodes(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	first := n.nodeID()
	flags := func(ids ...string) func(*signv1.Manifest) {
		want := map[string]bool{}
		for _, id := range ids {
			want[id] = true
		}
		return func(m *signv1.Manifest) {
			m.CredentialRoles = true
			for _, nd := range m.GetNodes() {
				nd.Credential = want[nd.GetId()]
			}
		}
	}
	set := func(ids []string, edit func(*signv1.Manifest)) []byte {
		return n.changeSet(n.owner, ops(&raftv1.SetCredentialNodes{NodeIds: ids, Manifest: n.nextManifest(edit, n.f.root)}), nil)
	}
	wantReject(t, n.apply(set([]string{first}, flags(first))), "operation 73")
	n.enableAll()
	// Another manifest operation can not turn it on on the way.
	sreq, req := n.newNodeRequest("n2")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
			m.CredentialRoles = true
		}, n.f.root)}), nil)), "not the current manifest")
	wantReject(t, n.apply(set(nil, flags())), "at least one")
	wantReject(t, n.apply(set([]string{first}, flags())), "manifest")
	wantReject(t, n.apply(set([]string{first, first}, flags(first))), "twice")
	// The review names the node (a report of the owner, 2026-12-02: it showed the ID).
	var firstName string
	if err := n.db.QueryRow(`SELECT name FROM nodes WHERE id = ?`, first).Scan(&firstName); err != nil {
		t.Fatal(err)
	}
	rv := n.preview(ops(&raftv1.SetCredentialNodes{NodeIds: []string{first}, Manifest: n.nextManifest(flags(first), n.f.root)}))
	if w := strings.Join(rv.Warnings, "\n"); !strings.Contains(w, "the credential nodes are "+firstName+":") {
		t.Errorf("the review: %v", rv.Warnings)
	}
	mustApply(t, n.apply(set([]string{first}, flags(first))))
	m := n.currentManifest()
	if !m.GetCredentialRoles() || !m.GetNodes()[0].GetCredential() {
		t.Fatalf("the manifest: %v", m)
	}
	wantReject(t, n.apply(set([]string{first}, flags(first))), "already")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetNodeCredentials{NodeId: first, Credentials: false}), nil)),
		"SetCredentialNodes")
	// A new voter: a credential node in the manifest (without the mark: refused).
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)}), nil)), "not the current manifest")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter",
		Manifest: n.nextManifest(func(m *signv1.Manifest) {
			withNode(req, signv1.ManifestNode_ROLE_VOTER)(m)
			m.Nodes[len(m.Nodes)-1].Credential = true
		}, n.f.root)}), nil)))
	creds := func(id string) int {
		var c int
		if err := n.db.QueryRow(`SELECT credentials FROM nodes WHERE id = ?`, id).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if creds(req.GetNodeId()) != 1 {
		t.Fatal("the new voter is not a credential node in the state")
	}
	// The list drops n2: in the manifest and in the state.
	mustApply(t, n.apply(set([]string{first}, flags(first))))
	if creds(req.GetNodeId()) != 0 || n.currentManifest().GetNodes()[1].GetCredential() {
		t.Error("n2 is still a credential node")
	}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetCredentialNodes{
		SetCredentialNodes: &raftv1.SetCredentialNodes{}}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
}
