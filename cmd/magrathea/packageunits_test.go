package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestPackageUnits (plan 42, ADR-0071): the deb and rpm packages install the units of a device that `magrathea
// install` writes (contrib/packages/device-units; nix/linuxpkg.nix reads it), and the files exist in contrib/.
func TestPackageUnits(t *testing.T) {
	b, err := os.ReadFile("../../contrib/packages/device-units")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(b))
	var want []string
	for _, u := range roleUnits[false] {
		want = append(want, u+".service", u+".path")
	}
	for _, u := range oneshotUnits[false] {
		want = append(want, u+".service")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("contrib/packages/device-units has %v, magrathea install writes %v", got, want)
	}
	for _, u := range got {
		if _, err := os.Stat("../../contrib/systemd/" + u); err != nil {
			t.Error(err)
		}
	}
}
