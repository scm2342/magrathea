//go:build !magrathea_agent

package main

import (
	"slices"
	"strings"
	"testing"
)

// TestNmPluginProgram (ADR-0072): NetworkManager starts the link nm-magrathea-service without arguments; the name
// selects nm-plugin, and the command is in the tree (hidden from the usage).
func TestNmPluginProgram(t *testing.T) {
	if got := programArgs("/usr/lib/magrathea/nm-magrathea-service", []string{"-bus-name", "x"}); !slices.Equal(got,
		[]string{"nm-plugin", "-bus-name", "x"}) {
		t.Errorf("programArgs: %v", got)
	}
	if got := programArgs("/usr/bin/magrathea", []string{"status"}); !slices.Equal(got, []string{"status"}) {
		t.Errorf("programArgs: %v", got)
	}
	var out, errb strings.Builder
	if code := commands().exec("magrathea", []string{"nm-plugin", "-h"}, cmdIO{stdout: &out, stderr: &errb}); code != 0 {
		t.Fatalf("nm-plugin -h: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String()+errb.String(), "NetworkManager VPN plugin") {
		t.Errorf("usage: %q %q", out.String(), errb.String())
	}
}
