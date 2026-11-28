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
	run([]string{"join", "-dir", t.TempDir(), "-tun-dev", "mg0", "-dns=false"}, &out, &errOut)
	if strings.Contains(errOut.String(), "flag provided but not defined") {
		t.Errorf("join: %s", errOut.String())
	}
}

// TestJoinFingerprint (plan 31, question 171): magrathea join -fingerprint confirms only the network with this
// fingerprint (the declarative join of NixOS); upper case and colons are fine.
func TestJoinFingerprint(t *testing.T) {
	fp := []byte{0xab, 0xcd, 0x01}
	for _, c := range []struct {
		want string
		ok   bool
	}{
		{"abcd01", true},
		{"AB:CD:01", true},
		{"abcd02", false},
		{"abcd", false},
	} {
		if got := fingerprintMatches(c.want, fp); got != c.ok {
			t.Errorf("%q: %v", c.want, got)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"join", "-dir", t.TempDir(), "-fingerprint", "zz", "MGJ1:x"}, &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "-fingerprint") {
		t.Errorf("a fingerprint that is not hex: %d %s", code, errOut.String())
	}
}
