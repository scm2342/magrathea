package admin

import (
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestGuardOf (S-228, SR-2026-12-09b): the guard is the field of the review, not a word in a warning (the warning of
// a new offline root names break-glass too).
func TestGuardOf(t *testing.T) {
	setRoot := &apiv1.Effects{Warnings: []string{"a new offline root: from now on, only the new root confirms the server " +
		"nodes and approves a break-glass (ADR-0044); keep the new key offline"}}
	if g := GuardOf(setRoot); g != "" {
		t.Errorf("the warning of SetRoot is a guard: %q", g)
	}
	managed := &apiv1.Effects{Guard: "the object type dns is managed by a file", Warnings: []string{"x"}}
	if g := GuardOf(managed); g != "the object type dns is managed by a file" {
		t.Errorf("the guard: %q", g)
	}
}

// TestProposerTargets (S-229): the proposer client uses only the nodes of the current manifest, with their pins from
// the manifest (a removed node, or a pin of the token that the manifest does not have, is not a target).
func TestProposerTargets(t *testing.T) {
	m := &signv1.Manifest{Nodes: []*signv1.ManifestNode{{Id: "nod_a", TlsSpkiHash: []byte("pin-a")}}}
	got := proposerTargets(m, []*apiv1.ProposerTarget{
		{NodeId: "nod_a", Base: "https://a", Pins: [][]byte{[]byte("old-pin")}},
		{NodeId: "nod_removed", Base: "https://r", Pins: [][]byte{[]byte("pin-r")}},
	})
	if len(got) != 1 || got[0].GetNodeId() != "nod_a" || len(got[0].GetPins()) != 1 || string(got[0].GetPins()[0]) != "pin-a" {
		t.Fatalf("the targets: %v", got)
	}
}

// TestTokenTargets (S-240, SR-2026-12-09b): a proposer token has the underlay endpoints first.
func TestTokenTargets(t *testing.T) {
	got := tokenTargets([]*localv1.Target{{Base: "https://10.87.0.1:7443", NodeId: "a", Overlay: true},
		{Base: "https://n1.example.org:7443", NodeId: "a"}, {Base: "https://10.87.0.2:7443", NodeId: "b", Overlay: true},
		{Base: "https://n2.example.org:7443", NodeId: "b"}})
	var bases []string
	for _, p := range got {
		bases = append(bases, p.GetBase())
	}
	want := []string{"https://n1.example.org:7443", "https://n2.example.org:7443", "https://10.87.0.1:7443",
		"https://10.87.0.2:7443"}
	if !slices.Equal(bases, want) {
		t.Errorf("the order: %v", bases)
	}
}
