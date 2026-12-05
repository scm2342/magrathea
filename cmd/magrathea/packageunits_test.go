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
