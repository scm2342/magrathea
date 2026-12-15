package fsm

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestNodeKeyProtection (plan 57 step i): the version report of a node carries how its signer keeps the wrapping key
// of its keys (credential, file, none). The state keeps it after the gate check/key-protection; a node of an older
// release does not keep it. Other values are refused.
func TestNodeKeyProtection(t *testing.T) {
	n := newAdminNet(t)
	node := n.nodeID()
	stored := func() string {
		t.Helper()
		var p string
		if err := n.db.QueryRow(`SELECT key_protection FROM node_versions WHERE node_id = ?`, node).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var old []string // a node without the gate
	for _, f := range Features() {
		if f != featureKeyProtection {
			old = append(old, f)
		}
	}
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.47.0",
		Features: old, KeyProtection: "file"})))
	if p := stored(); p != "" {
		t.Errorf("before the gate: %q", p)
	}
	for _, p := range []string{"file", "credential", "host", "none", ""} { // host: S-366
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.48.0",
			Features: Features(), KeyProtection: p})))
		if got := stored(); got != p {
			t.Errorf("after the gate: %q, want %q", got, p)
		}
	}
	for _, bad := range []string{"tpm", "File", "file\n"} {
		res := n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.48.0",
			Features: Features(), KeyProtection: bad}))
		if !res.Rejected() {
			t.Errorf("accepted the protection %q", bad)
		}
	}
	if !slices.Contains(Features(), featureKeyProtection) {
		t.Error("the binary does not have the gate")
	}
}
