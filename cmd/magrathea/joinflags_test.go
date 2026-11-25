package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestJoinAcceptsAgentFlags: the NixOS module gives magrathea-join the flags of the agent, also -dns=false
// (services.magrathea.agent.dns = false; VM test settings).
func TestJoinAcceptsAgentFlags(t *testing.T) {
	var out, errOut bytes.Buffer
	joinMain([]string{"-dir", t.TempDir(), "-tun-dev", "mg0", "-dns=false"}, strings.NewReader(""), &out, &errOut)
	if strings.Contains(errOut.String(), "flag provided but not defined") {
		t.Errorf("join: %s", errOut.String())
	}
}
