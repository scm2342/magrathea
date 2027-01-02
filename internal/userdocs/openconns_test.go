package userdocs

import (
	"strings"
	"testing"
)

// TestOpenConnectionsNeedARelease (S-673, SR-2027-01-02): an open connection of a device that lost a group stops only at
// a destination with release 0.60 or later. The pages that say what a restriction or the loss of a group does have this
// condition.
func TestOpenConnectionsNeedARelease(t *testing.T) {
	for _, p := range []string{"doc/admin/gatekeepers.md", "doc/admin/consent.md", "doc/admin/devices.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		page = strings.Join(strings.Fields(page), " ")
		if !strings.Contains(page, "a destination with release 0.60 or later") || !strings.Contains(page, "#the-open-connections") {
			t.Errorf("%s does not say which release stops the open connections", p)
		}
		if p == "doc/admin/gatekeepers.md" && !strings.Contains(page, "`-strict-outbound`") {
			t.Errorf("%s does not say what closes a silent connection", p)
		}
	}
}
