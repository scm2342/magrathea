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
	// S-397: only Linux has systemd; the group magrathea-users is only of Linux.
	if runtime.GOOS != "linux" {
		for name, s := range map[string]string{"AgentStatus": AgentStatus, "AgentUsers": AgentUsers, "RestartAgent": RestartAgent} {
			if strings.Contains(s, "systemctl") || strings.Contains(s, "magrathea-users") {
				t.Errorf("%s on %s: %q", name, runtime.GOOS, s)
			}
		}
	}
	if !strings.Contains(AsAdmin("magrathea status"), "magrathea status") {
		t.Errorf("AsAdmin: %q", AsAdmin("magrathea status"))
	}
}
