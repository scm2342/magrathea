package fsm

import (
	"slices"
	"strings"
	"testing"
)

// TestWorkloadTokenExistingInstance (S-633): a token with the name of an instance that exists gives that instance new
// keys at the enrollment; its review is high with a warning. A token with a new name stays medium (one use).
func TestWorkloadTokenExistingInstance(t *testing.T) {
	n := newWorkloadNet(t)
	w := n.class()
	mustApply(t, n.applyV2(ops(w)))
	n.instance(w.Id, "web1", "file", n.now, n.now+3600_000)
	fresh := n.classToken(w.Id, "wl-new", 1)
	fresh.Instance = "web2"
	rv, err := Preview(ctx, n.db, n.owner.user, ops(fresh), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if rv.Risk != RiskMedium {
		t.Errorf("a token with a new name: risk %v, want medium", rv.Risk)
	}
	same := n.classToken(w.Id, "wl-same", 1)
	same.Instance = "web1"
	rv, err = Preview(ctx, n.db, n.owner.user, ops(same), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if rv.Risk != RiskHigh || !slices.ContainsFunc(rv.Warnings, func(s string) bool {
		return strings.Contains(s, "web1") && strings.Contains(s, "new keys")
	}) {
		t.Errorf("a token with the name of an instance: risk %v, warnings %q", rv.Risk, rv.Warnings)
	}
}
