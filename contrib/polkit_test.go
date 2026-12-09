package contrib

import (
	"os"
	"strings"
	"testing"
)

// TestPolkitGrantTexts (S-227, SR-2026-12-09b): the action grant covers each grant of the host (the debug grant, the
// carrier grant, the locked settings); the text that polkit shows names them, not only the debug grant.
func TestPolkitGrantTexts(t *testing.T) {
	b, err := os.ReadFile("polkit/org.magrathea.agent.policy")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, `<action id="org.magrathea.agent.grant">`)
	j := strings.Index(s, `<action id="org.magrathea.agent.grant-other">`)
	if i < 0 || j < i {
		t.Fatal("no action grant")
	}
	if a := s[i:j]; !strings.Contains(a, "carrier") || !strings.Contains(a, "locked settings") {
		t.Errorf("the action grant names only the debug grant:\n%s", a)
	}
}
