package fsm

import (
	"errors"
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// lackOf calls featureLack in a transaction of the state.
func (n *testNet) lackOf(f string) []string {
	t := n.t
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

// notBase treats the known feature f as a feature after the base (release 0.15.0) for the test: the gate and the
// ratchet apply to it.
func notBase(t *testing.T, f string) {
	t.Helper()
	if !baseFeatures[f] {
		t.Fatalf("%s is not a base feature", f)
	}
	delete(baseFeatures, f)
	t.Cleanup(func() { baseFeatures[f] = true })
}

// TestFeatureRatchet (F23 of the security review of 0.11.0): one node could turn a check off for the cluster when
// it reports fewer features. The ratchet keeps an enabled feature enabled; a binary that does not know an enabled
// feature stops (as for an unknown command).
func TestFeatureRatchet(t *testing.T) {
	notBase(t, featureDecisionRoles)
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	report := func(features []string) {
		t.Helper()
		fs := slices.Clone(features)
		slices.Sort(fs)
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.16.0",
			Features: fs})))
	}
	without := slices.DeleteFunc(slices.Clone(Features()), func(s string) bool { return s == featureDecisionRoles })

	// Not reported: not enabled.
	report(without)
	if len(n.lackOf(featureDecisionRoles)) == 0 {
		t.Fatal("enabled without a report")
	}
	// Reported by all nodes: enabled; a later report without it (a downgrade) does not turn it off.
	report(Features())
	if len(n.lackOf(featureDecisionRoles)) != 0 {
		t.Fatal("not enabled")
	}
	report(without)
	if lack := n.lackOf(featureDecisionRoles); len(lack) != 0 {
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
