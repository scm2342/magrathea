package main

import (
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/agent"
)

// TestS317DiscoveryLine (S-317, SR-2026-12-14): the fields of the unsigned discovery document reach the terminal
// without control characters: a host of the document can not write a line that looks like the fingerprint.
func TestS317DiscoveryLine(t *testing.T) {
	en := &agent.DiscoveryEntry{Network: "prod\nFingerprint: aaaa", Display: "Acme\x1b[2K", Methods: []string{"idp\r"}}
	got := discoveryLine(en, "example.org")
	if strings.ContainsAny(got[:len(got)-1], "\n\r\x1b") {
		t.Errorf("the line has a control character: %q", got)
	}
	if !strings.Contains(got, `prod\x0aFingerprint`) {
		t.Errorf("the network is not visible as an escape: %q", got)
	}
}

// TestS317ManyNetworks: the error of a domain with more than one network names the networks without control
// characters.
func TestS317ManyNetworks(t *testing.T) {
	e := &agent.ErrManyNetworks{Networks: []agent.DiscoveryEntry{{Network: "a\x1b]0;x\x07"}, {Network: "b"}}}
	if strings.ContainsAny(e.Error(), "\x1b\x07") {
		t.Errorf("the error has a control character: %q", e.Error())
	}
}
