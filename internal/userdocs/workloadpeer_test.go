package userdocs

import (
	"strings"
	"testing"
)

// TestWorkloadCallerData (S-634): each instance of a workload class gets the certificate of each caller (the login,
// the device name, all groups) and its underlay address through Nebula, also without the option identity; the privacy
// page and the pages of the admin say so.
func TestWorkloadCallerData(t *testing.T) {
	for _, p := range []string{"doc/privacy.md", "doc/admin/workloads.md", "doc/admin/workload-library.md",
		"doc/admin/workload-run.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(page), " "), "also without the option `identity`") {
			t.Errorf("%s does not say what an instance gets of each caller without the option identity", p)
		}
	}
}
