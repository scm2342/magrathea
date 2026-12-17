package userdocs

import (
	"strings"
	"testing"
)

// TestUserPagesNameWindows (S-397, SR-2026-12-17): the user guide says for each system who can use, switch and forget
// a device: each statement for a Mac has one for Windows too.
func TestUserPagesNameWindows(t *testing.T) {
	for _, p := range []string{"doc/user/security.md", "doc/user/daily-use.md", "doc/user/join.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(page), " ")
		if mac, win := strings.Count(text, "On a Mac"), strings.Count(text, "On Windows"); win < mac {
			t.Errorf("%s: %d statements for a Mac, %d for Windows", p, mac, win)
		}
	}
}
