package hint

import (
	"runtime"
	"strings"
	"testing"
)

// TestTexts (plan 52 step k): each text of the platform is set; Windows names no sudo and no systemctl.
func TestTexts(t *testing.T) {
	for name, s := range map[string]string{"Elevated": Elevated, "StartAgent": StartAgent, "AgentStatus": AgentStatus, "AgentUsers": AgentUsers,
		"RestartAgent": RestartAgent, "RefusedNext": RefusedNext, "AsAdmin": AsAdmin("magrathea status")} {
		if s == "" {
			t.Errorf("%s is empty", name)
		}
		if runtime.GOOS == "windows" && (strings.Contains(s, "sudo") || strings.Contains(s, "systemctl")) {
			t.Errorf("%s on Windows: %q", name, s)
		}
	}
	if !strings.Contains(AsAdmin("magrathea status"), "magrathea status") {
		t.Errorf("AsAdmin: %q", AsAdmin("magrathea status"))
	}
}
