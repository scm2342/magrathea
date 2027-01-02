package userdocs

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestPolkitActionsInThePage (S-683, SR-2027-01-02): the page of the hosts names each polkit action of the agent.
func TestPolkitActionsInThePage(t *testing.T) {
	page, err := Read("doc/admin/hosts.md")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := os.ReadFile("../../contrib/polkit/org.magrathea.agent.policy")
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`<action id="org\.magrathea\.agent\.([a-z-]+)">`).FindAllStringSubmatch(string(policy), -1)
	if len(ids) < 10 {
		t.Fatalf("only %d actions in the policy", len(ids))
	}
	for _, id := range ids {
		if !strings.Contains(page, "`"+id[1]+"`") {
			t.Errorf("doc/admin/hosts.md does not name the polkit action %s", id[1])
		}
	}
}
