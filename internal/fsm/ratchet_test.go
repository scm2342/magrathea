package fsm

import (
	"errors"
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// lackOf calls featureLack in a transaction of the state.
func (n *adminNet) lackOf(t *testing.T, f string) []string {
	t.Helper()
	tx, err := n.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	lack, err := featureLack(ctx, &apply{tx: tx, cfg: &n.m.cfg, env: &raftv1.Envelope{}}, f)
	if err != nil {
		t.Fatal(err)
	}
	return lack
}

// TestFeatureRatchet (F23 of the security review of 0.11.0): one node can turn a check off for the cluster when it
// reports fewer features. With the ratchet (a feature itself), an enabled feature stays enabled; a binary that does
// not know an enabled feature stops (as for an unknown command).
func TestFeatureRatchet(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	report := func(features []string) {
		t.Helper()
		fs := slices.Clone(features)
		slices.Sort(fs)
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.14.0",
			Features: fs})))
	}
	without := func(f string) []string {
		return slices.DeleteFunc(slices.Clone(Features()), func(s string) bool { return s == f || s == featureRatchet })
	}

	// Without the ratchet (an older cluster): a report with fewer features turns the check off.
	report(without(""))
	report(without(featureDecisionRoles))
	if len(n.lackOf(t, featureDecisionRoles)) == 0 {
		t.Fatal("without the ratchet, the feature stays enabled")
	}

	// With the ratchet: enabled features stay enabled.
	report(Features())
	if len(n.lackOf(t, featureDecisionRoles)) != 0 {
		t.Fatal("not enabled")
	}
	report(append(without(featureDecisionRoles), featureRatchet))
	if lack := n.lackOf(t, featureDecisionRoles); len(lack) != 0 {
		t.Fatalf("a downgrade turned the check off: %v", lack)
	}

	// A binary that does not know an enabled feature stops at the next entry.
	if _, err := n.db.Exec(`INSERT INTO enabled_features VALUES ('check/from-a-newer-binary')`); err != nil {
		t.Fatal(err)
	}
	n.index++
	if _, err := n.m.Apply(ctx, n.index, 1, n.seal(n.changeSetV2(n.owner, ops(n.group("x")), v2{}))); !errors.Is(err, ErrUnknownCommand) {
		t.Fatalf("err %v, want ErrUnknownCommand", err)
	}
}
