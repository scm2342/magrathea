package contrib

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestKeyUnitsSandbox (SR-2026-12-26b, S-579): each one-time root unit that makes wrapping keys has the sandbox that
// doc/installation.md names, in contrib/ and in nix/module.nix.
func TestKeyUnitsSandbox(t *testing.T) {
	units, err := filepath.Glob("systemd/magrathea-*-key.service")
	if err != nil || len(units) < 3 {
		t.Fatalf("the key units: %v %v", units, err)
	}
	// The build of the check go-test has no nix/: then only the units of contrib are checked.
	module, err := os.ReadFile("../nix/module.nix")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	lines := []string{"ProtectSystem=full", "ProtectHome=yes", "PrivateTmp=yes", "PrivateNetwork=yes",
		"NoNewPrivileges=yes"}
	nix := []string{`ProtectSystem = "full";`, "ProtectHome = true;", "PrivateTmp = true;", "PrivateNetwork = true;",
		"NoNewPrivileges = true;"}
	for _, u := range units {
		b, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			if !strings.Contains(string(b), "\n"+l+"\n") {
				t.Errorf("%s: no %s", u, l)
			}
		}
		if module == nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(u), ".service")
		m := regexp.MustCompile(`(?s)systemd\.services\.` + regexp.QuoteMeta(name) + ` = \{.*?\n        \};`).Find(module)
		if m == nil {
			t.Errorf("nix/module.nix: no unit %s", name)
			continue
		}
		for _, l := range nix {
			if !strings.Contains(string(m), l) {
				t.Errorf("nix/module.nix %s: no %s", name, l)
			}
		}
	}
}
