package mobile

import (
	"testing"

	"github.com/scm2342/magrathea/internal/agent"
)

// TestAgentVersion: the agent of the app reports the version of the core (set by the build), not "dev". Before
// this fix (releases 0.19 to 0.35.0) the app did not set agent.Version, and all Android devices showed "(agent dev)".
func TestAgentVersion(t *testing.T) {
	oldCore, oldAgent := Version, agent.Version
	t.Cleanup(func() { Version, agent.Version = oldCore, oldAgent })
	Version, agent.Version = "0.35.0-test", "dev"
	NewCore(t.TempDir(), newFakePlatform(t))
	if agent.Version != "0.35.0-test" {
		t.Errorf("the agent reports the version %q, want %q", agent.Version, "0.35.0-test")
	}
}
