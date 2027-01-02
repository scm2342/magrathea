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

// TestPolkitProveActions (plan 79 §4.11): the consent to proofs of the device ID needs the own password (as the action
// grant); for a host that another user joined, the password of an admin.
func TestPolkitProveActions(t *testing.T) {
	b, err := os.ReadFile("polkit/org.magrathea.agent.policy")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for action, active := range map[string]string{"org.magrathea.agent.prove": "auth_self",
		"org.magrathea.agent.prove-other": "auth_admin"} {
		i := strings.Index(s, `<action id="`+action+`">`)
		if i < 0 {
			t.Fatalf("no action %s", action)
		}
		a := s[i:]
		a = a[:strings.Index(a, "</action>")]
		if !strings.Contains(a, "<allow_active>"+active+"</allow_active>") || !strings.Contains(a, "<allow_any>auth_admin</allow_any>") {
			t.Errorf("the action %s:\n%s", action, a)
		}
	}
}
