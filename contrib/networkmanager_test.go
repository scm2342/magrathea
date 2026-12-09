package contrib

import (
	"os"
	"strings"
	"testing"
)

// TestNMPluginPrivateConnections: the tray adds a private profile (connection.permissions of one user).
// NetworkManager 1.58 refuses it ("The 'magrathea' plugin doesn't support private connections.") unless the .name file
// says supports-safe-private-file-access=true: the plugin reads no file that the connection names (no secrets, no
// certificates; the agent has the keys). Seen on a NixOS desktop with NetworkManager 1.58.1.
func TestNMPluginPrivateConnections(t *testing.T) {
	b, err := os.ReadFile("networkmanager/nm-magrathea-service.name")
	if err != nil {
		t.Fatal(err)
	}
	group := ""
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			group = line
		}
		if group == "[VPN Connection]" && strings.ReplaceAll(line, " ", "") == "supports-safe-private-file-access=true" {
			found = true
		}
	}
	if !found {
		t.Errorf("no supports-safe-private-file-access=true in [VPN Connection]:\n%s", b)
	}
}

// TestNMUnmanagedNebula (ADR-0084): NetworkManager does not manage the Nebula interface (the default TUN device mg0 of
// the agent): else it removes its addresses before a sleep (the VM test nm-plugin found it with networking off).
func TestNMUnmanagedNebula(t *testing.T) {
	b, err := os.ReadFile("networkmanager/90-magrathea.conf")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\n[device-magrathea-nebula]\n", "\nmatch-device=interface-name:mg0\n", "\nmanaged=0\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %q in 90-magrathea.conf", want)
		}
	}
}
