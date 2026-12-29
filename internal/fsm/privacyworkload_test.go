package fsm

import (
	"slices"
	"strings"
	"testing"
)

// TestPrivacyIdentityWorkload (S-627): a class with the option identity makes a new version of the privacy notice that
// names it, and the review of the option warns as for a service with the identity (S-525).
func TestPrivacyIdentityWorkload(t *testing.T) {
	n := newWorkloadNet(t)
	doc := n.privacyDoc()
	w := n.class()
	w.Identity = true
	rv, err := Preview(ctx, n.db, n.owner.user, ops(w), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rv.Warnings, func(s string) bool {
		return strings.Contains(s, "identity of the caller") && strings.Contains(s, "learns the logins")
	}) {
		t.Errorf("no warning of the identity in the review: %q", rv.Warnings)
	}
	mustApply(t, n.applyV2(ops(w)))
	d, err := DocumentByHash(ctx, n.db, doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetVersion() != 2 || !strings.Contains(d.GetText(), "(setting: identity of the caller, on: 1 workload class)") {
		t.Fatalf("version %d:\n%s", d.GetVersion(), d.GetText())
	}
}
