package admin

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
