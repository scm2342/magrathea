package userdocs

import (
	"strings"
	"testing"
)

// TestCaptureForUsers (S-664, SR-2026-12-29b): the local diagnostic capture is a function of the user of a device; the
// page of the problems and the security page of the users name it.
func TestCaptureForUsers(t *testing.T) {
	for _, p := range []string{"doc/user/problems.md", "doc/user/security.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(page), " "), "local diagnostic capture") {
			t.Errorf("%s does not name the local diagnostic capture", p)
		}
	}
}
