//go:build !darwin && !openbsd && !freebsd && !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPolkitRule: `magrathea install` on a host without the polkit daemon (question 312). A device needs polkit for
// "disconnect", "connect" and the overlay DNS: install refuses, unless -without-polkit. A server node needs it only for
// the overlay DNS: a warning.
func TestPolkitRule(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		server, without, present bool
		wantErr, wantWarn        string
	}{
		{name: "device with polkit", present: true},
		{name: "server with polkit", server: true, present: true},
		{name: "device with polkit and the flag", without: true, present: true},
		{name: "device without polkit", wantErr: "-without-polkit"},
		{name: "device without polkit, the flag", without: true, wantWarn: "disconnect"},
		{name: "server without polkit", server: true, wantWarn: "overlay DNS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warn, err := polkitRule(tc.server, tc.without, tc.present, "no polkit.service")
			switch {
			case tc.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "polkitd") {
					t.Fatalf("err %v, want it to contain %q and the package", err, tc.wantErr)
				}
			case err != nil:
				t.Fatalf("unexpected error %v", err)
			}
			if tc.wantWarn == "" && warn != "" {
				t.Fatalf("unexpected warning %q", warn)
			}
			if !strings.Contains(warn, tc.wantWarn) {
				t.Fatalf("warning %q, want it to contain %q", warn, tc.wantWarn)
			}
		})
	}
}

// TestInstallRefusesPackage (S-106, SR-2026-12-04): on a host with the deb or rpm package (its units in
// /usr/lib/systemd/system), `magrathea install` and `magrathea uninstall` refuse: units in /etc would override the
// units of the package, and uninstall -purge would delete the state of the package.
func TestInstallRefusesPackage(t *testing.T) {
	unit := filepath.Join(t.TempDir(), "magrathea-agent.service")
	if err := os.WriteFile(unit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := packageUnit
	packageUnit = unit
	t.Cleanup(func() { packageUnit = old })
	for _, args := range [][]string{{"install"}, {"uninstall", "-purge"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), "the package") {
			t.Errorf("%v: exit %d, %s", args, code, errb.String())
		}
	}
}

// TestInstallRefusesPackageRoles (release 0.37, plan 42 steps h and i): `install -server` and `install -edge` (and
// `uninstall` of them) refuse a host with the package of the role (use the package manager), and a host with the
// package magrathea (install the package magrathea-server or magrathea-edge instead).
func TestInstallRefusesPackageRoles(t *testing.T) {
	if Variant == "agent" {
		t.Skip("the minimal build magrathea-agent has no server and no edge (it refuses -server and -edge before)")
	}
	dir := t.TempDir()
	unit := func(name string) string { return filepath.Join(dir, name) }
	oldDev, oldSrv, oldEdge := packageUnit, packageServerUnit, packageEdgeUnit
	packageUnit, packageServerUnit, packageEdgeUnit = unit("magrathea-agent.service"), unit("magrathea-server.service"),
		unit("magrathea-edge.service")
	t.Cleanup(func() { packageUnit, packageServerUnit, packageEdgeUnit = oldDev, oldSrv, oldEdge })
	refused := func(want string, args ...string) {
		t.Helper()
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 1 || !strings.Contains(errb.String(), want) {
			t.Errorf("%v: exit %d, %s", args, code, errb.String())
		}
	}
	// Only the package magrathea: the roles need their packages.
	if err := os.WriteFile(packageUnit, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refused("magrathea-server", "install", "-server")
	refused("magrathea-edge", "install", "-edge")
	// The packages of the roles: the package manager.
	for _, f := range []string{packageServerUnit, packageEdgeUnit} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refused("the package", "install", "-server")
	refused("the package", "uninstall", "-server")
	refused("the package", "install", "-edge")
	refused("the package", "uninstall", "-edge")
}

// TestPurgeFolders (plan 71 §6): uninstall -purge of a device also deletes the folder of the manifest chain, and a server
// node deletes the keys of its signer, not the folder of a device on the same host.
func TestPurgeFolders(t *testing.T) {
	if got := strings.Join(purgeFolders("/s", false), " "); got != "/s /var/lib/magrathea-identity" {
		t.Errorf("a device: %s", got)
	}
	if got := strings.Join(purgeFolders("/s", true), " "); got != "/s /var/lib/magrathea-signer" {
		t.Errorf("a server node: %s", got)
	}
}
