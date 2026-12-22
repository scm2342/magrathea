package contrib

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestServicesUnitSockets (S-437, SR-2026-12-19): the proxies of the services run with the group magrathea, and
// Landlock does not limit a connect to a Unix socket with a path. So the unit magrathea-services hides the directories
// of the sockets of the host: the Nebula of the host, the agent and the server. nix/module.nix has the same list.
func TestServicesUnitSockets(t *testing.T) {
	unit, err := os.ReadFile("systemd/magrathea-services.service")
	if err != nil {
		t.Fatal(err)
	}
	// The build of the check go-test has no nix/: then only the unit of contrib is checked.
	module, err := os.ReadFile("../nix/module.nix")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)servicesUnit = dataDir: \{.*?\n  \};`).Find(module)
	if module != nil && m == nil {
		t.Fatal("no servicesUnit in nix/module.nix")
	}
	for _, dir := range []string{"/run/magrathea", "/run/magrathea-agent", "/run/magrathea-server",
		"/run/magrathea-signer", "/run/magrathea-wgbridge", "/run/magrathea-server-wgbridge"} {
		if !strings.Contains(string(unit), "InaccessiblePaths=-"+dir+"\n") {
			t.Errorf("the unit does not hide %s", dir)
		}
		if module != nil && !strings.Contains(string(m), `"-`+dir+`"`) {
			t.Errorf("nix/module.nix does not hide %s", dir)
		}
	}
}

// TestServicesUnitIOUring (S-466, SR-2026-12-22): io_uring makes a unix socket past the seccomp filter of a proxy
// (IORING_OP_SOCKET). The unit refuses the io_uring calls as a second layer; nix/module.nix has the same line.
func TestServicesUnitIOUring(t *testing.T) {
	const deny = "~io_uring_setup io_uring_enter io_uring_register"
	unit, err := os.ReadFile("systemd/magrathea-services.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "\nSystemCallFilter="+deny+"\n") {
		t.Error("the unit permits io_uring")
	}
	module, err := os.ReadFile("../nix/module.nix")
	if os.IsNotExist(err) {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)servicesUnit = dataDir: \{.*?\n  \};`).Find(module)
	if !strings.Contains(string(m), `"`+deny+`"`) {
		t.Error("nix/module.nix permits io_uring")
	}
}

// TestServicesUnitGroup (S-474, SR-2026-12-22): the recipe of doc/admin/service-identity.md for a backend without
// the check of the uid gives the socket directory and the socket to the group magrathea-services. The supervisor
// runs with Group=magrathea: systemd gives it the group magrathea-services only through SupplementaryGroups.
func TestServicesUnitGroup(t *testing.T) {
	unit, err := os.ReadFile("systemd/magrathea-services.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(unit), "\nSupplementaryGroups=magrathea-services\n") {
		t.Error("the unit does not have the group magrathea-services")
	}
	doc, err := os.ReadFile("../doc/admin/service-identity.md")
	if err == nil && !strings.Contains(string(doc), "SocketGroup=magrathea-services") {
		t.Error("the recipe of the documentation uses another group")
	}
	module, err := os.ReadFile("../nix/module.nix")
	if os.IsNotExist(err) {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)servicesUnit = dataDir: \{.*?\n  \};`).Find(module)
	if !strings.Contains(string(m), `SupplementaryGroups = [ "magrathea-services" ];`) {
		t.Error("nix/module.nix does not give the group magrathea-services")
	}
}
