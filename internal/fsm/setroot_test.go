package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestSetRoot (ADR-0044, F10): the rotation of the offline root: the next manifest has the new root, the old and
// the new root sign it; another manifest operation can not change the root.
func TestSetRoot(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	nw, _, _ := sign.GenerateEd25519()
	to := func(m *signv1.Manifest) { m.RootPubkey = nw.Public().Key }
	op := func(m *signv1.Signed) *raftv1.SetRoot {
		return &raftv1.SetRoot{RootPubkey: nw.Public().Key, Manifest: m}
	}

	wantReject(t, n.apply(n.changeSet(n.owner, ops(op(n.nextManifest(to, n.f.root))), nil)), "new root must sign")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op(n.nextManifest(to, nw))), nil)), "manifest")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op(n.nextManifest(func(*signv1.Manifest) {}, n.f.root, nw))), nil)),
		"manifest")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetRoot{RootPubkey: []byte("short"),
		Manifest: n.nextManifest(to, n.f.root, nw)}), nil)), "root key")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(op(n.nextManifest(to, n.f.root, nw))), nil)))
	if string(n.currentManifest().GetRootPubkey()) != string(nw.Public().Key) {
		t.Fatal("the manifest does not have the new root")
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op(n.nextManifest(func(*signv1.Manifest) {}, nw))), nil)), "already")
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetRoot{SetRoot: &raftv1.SetRoot{}}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
}
