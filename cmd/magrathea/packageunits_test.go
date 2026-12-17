//go:build !darwin && !openbsd && !freebsd && !windows

package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestPackageUnits (plan 42, ADR-0071): the deb and rpm packages install the units that `magrathea install` writes:
// of a device in the package magrathea (contrib/packages/device-units), of a server node in the package
// magrathea-server (contrib/packages/server-units, release 0.37, plan 42 step h); nix/linuxpkg.nix reads the lists, and
// the files exist in contrib/.
func TestPackageUnits(t *testing.T) {
	for _, c := range []struct {
		file   string
		server bool
	}{{"device-units", false}, {"server-units", true}} {
		b, err := os.ReadFile("../../contrib/packages/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Fields(string(b))
		var want []string
		for _, u := range roleUnits[c.server] {
			want = append(want, u+".service", u+".path")
		}
		for _, u := range oneshotUnits[c.server] {
			want = append(want, u+".service")
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("contrib/packages/%s has %v, magrathea install writes %v", c.file, got, want)
		}
		for _, u := range got {
			if _, err := os.Stat("../../contrib/systemd/" + u); err != nil {
				t.Error(err)
			}
		}
	}
}

// TestPackageScriptsSafe (S-159, S-160, SR-2026-12-05b): magrathea-join enables the path units of a device (the
// scripts of a role package disabled them on a host that did not join); the scripts write the marker of a removal
// without following a symlink (the directory belongs to the user magrathea).
func TestPackageScriptsSafe(t *testing.T) {
	join, err := os.ReadFile("../../contrib/bin/magrathea-join")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(join), "systemctl enable --now magrathea-agent.path magrathea-nebula.path") {
		t.Error("magrathea-join does not enable the path units of a device")
	}
	for _, f := range []string{"../../contrib/packages/preremove.sh", "../../contrib/packages/server/preremove.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "package-removed") && strings.Contains(l, ">") && !strings.Contains(l, "set -C") {
				t.Errorf("%s: the marker follows a symlink: %s", f, strings.TrimSpace(l))
			}
		}
	}
}
