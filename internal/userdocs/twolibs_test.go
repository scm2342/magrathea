package userdocs

import (
	"strings"
	"testing"
)

// TestOneLibraryInAProcess (S-643, SR-2026-12-29): both pages of the C libraries say that one process must not load
// both (two Go runtimes).
func TestOneLibraryInAProcess(t *testing.T) {
	for _, p := range []string{"doc/admin/workload-library.md", "doc/admin/service-identity-library.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(page), " "), "**One library of Magrathea in a process.**") {
			t.Errorf("%s does not say that one process must not load both libraries", p)
		}
	}
}
