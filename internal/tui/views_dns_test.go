package tui

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestStatusDNSFull (plan 31, question 170): the mode full (for example with an exit node) is not "off".
func TestStatusDNSFull(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true}}
	f.dns = &localv1.LocalDNS{Mode: "full", Zone: "home.internal", Names: 3,
		Reason: "an exit node is in use: all names go to dns.servers (exit.dns)", Resolved: true, ResolvedDetail: "ok"}
	m := start(t, f)
	got := strings.Join(m.deviceView(), "\n")
	if strings.Contains(got, "off:") || !strings.Contains(got, "full, zone home.internal") ||
		!strings.Contains(got, "an exit node is in use") {
		t.Errorf("status:\n%s", got)
	}
}

// TestStatusNewTunnels (plan 65 step a): the section NEW TUNNELS with the lines of status -peers; none without them.
func TestStatusNewTunnels(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{UserId: "usr_carol", Login: "carol", HasCredentials: true}}
	m := start(t, f)
	if got := strings.Join(m.deviceView(), "\n"); strings.Contains(got, "NEW TUNNELS") {
		t.Fatalf("a section without new tunnels:\n%s", got)
	}
	f.connects = []*localv1.LocalConnect{{TimeMs: 1, Name: "nas", DurationMs: 2300, Path: "relay", Tries: 4}}
	m = start(t, f)
	got := strings.Join(m.deviceView(), "\n")
	if !strings.Contains(got, "NEW TUNNELS") || !strings.Contains(got, "nas  2.3 s  through a relay  4 tries") {
		t.Errorf("status:\n%s", got)
	}
}
