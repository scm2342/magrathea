package fsm

import (
	"maps"
	"slices"
	"testing"

	"github.com/scm2342/magrathea/internal/labels"
)

// TestRolesOfTheLabelTable (plan 67 B10): the label table of the frontends has the roles of the state machine.
func TestRolesOfTheLabelTable(t *testing.T) {
	got, want := labels.RoleNames(), slices.Sorted(maps.Keys(knownRoles))
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the label table has %v, the state machine %v", got, want)
	}
}
