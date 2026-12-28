package main

import (
	"strings"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestExitLinesFirewallOff (S-248, SR-2026-12-10): with the firewall mode off, Magrathea does not enforce the kill
// switch; the status does not say "kill switch on".
func TestExitLinesFirewallOff(t *testing.T) {
	e := &localv1.LocalExit{Mode: "required", ExitNodes: []string{"home"}, Active: "home", KillSwitch: true}
	if got := strings.Join(exitLines(e), "\n"); !strings.Contains(got, "kill switch on") {
		t.Errorf("managed: %s", got)
	}
	e.FirewallMode = "off"
	got := strings.Join(exitLines(e), "\n")
	if strings.Contains(got, "kill switch on") || !strings.Contains(got, "not enforced by Magrathea") {
		t.Errorf("off: %s", got)
	}
	if s := killSwitchText(true, "off"); strings.Contains(s, "kill switch on") {
		t.Errorf("the status from the files: %s", s)
	}
}

// TestExitLinesFallBack (plan 72): an exit node in use without a tunnel does not look like a working one.
func TestExitLinesFallBack(t *testing.T) {
	e := &localv1.LocalExit{Mode: "default-on", ExitNodes: []string{"eu-1"}, Active: "eu-1", FallBack: true}
	if got := exitLines(e)[0]; got != "Exit node:   eu-1 (not reachable: the traffic goes directly)" {
		t.Errorf("%q", got)
	}
}
