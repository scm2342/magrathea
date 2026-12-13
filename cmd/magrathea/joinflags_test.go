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
	// S-298 (SR-2026-12-13b): a fingerprint of only separators is empty: refused, not "compare nothing, answer yes".
	for _, fp := range []string{":", " : ", "::"} {
		out.Reset()
		errOut.Reset()
		if code := run([]string{"join", "-dir", t.TempDir(), "-fingerprint", fp, "MGJ1:x"}, &out, &errOut); code != 2 ||
			!strings.Contains(errOut.String(), "-fingerprint") {
			t.Errorf("the fingerprint %q: %d %s", fp, code, errOut.String())
		}
	}
}

// TestJoinStdin (S-19, release 0.26): without an argument, magrathea join reads the join text from stdin (one
// line, at most 64 KiB); -yes without -fingerprint gives a warning.
func TestJoinStdin(t *testing.T) {
	for in, want := range map[string]string{"MGJ1:abc\ny\n": "MGJ1:abc", "  example.org  ": "example.org"} {
		got, err := readJoinLine(bytes.NewBufferString(in))
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := readJoinLine(bytes.NewBufferString("\n")); err == nil {
		t.Error("an empty line")
	}
	if _, err := readJoinLine(bytes.NewBufferString(strings.Repeat("a", maxJoinText+1))); err == nil {
		t.Error("a text that is too long")
	}
	// The rest of stdin stays for the confirmation.
	b := bytes.NewBufferString("MGJ1:x\ny\n")
	if _, err := readJoinLine(oneByte{b}); err != nil || b.String() != "y\n" {
		t.Errorf("the rest of stdin: %q %v", b.String(), err)
	}
	saved := stdin
	defer func() { stdin = saved }()
	stdin = bytes.NewBufferString("MGJ1:not-a-descriptor\n")
	var out, errOut bytes.Buffer
	code := run([]string{"join", "-dir", t.TempDir(), "-yes"}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "warning: -yes") || strings.Contains(errOut.String(), "usage") {
		t.Errorf("join from stdin: %d %s", code, errOut.String())
	}
}
