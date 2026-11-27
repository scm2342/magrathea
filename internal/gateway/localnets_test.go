package gateway

import (
	"context"
	"strings"
	"testing"
)

// TestExitLocalNetworks (F27 of the security review of 0.11.0): the isolation of an exit node used a fixed list (each
// global IPv6 network counted as public), and the services on the addresses of the exit host were open. The script
// drops the networks of the routes of the host (from its routing table, also IPv6), and an input chain drops the
// traffic from the overlay to a local address that is not an overlay address (except the networks of a route).
func TestExitLocalNetworks(t *testing.T) {
	f := &File{Dev: "mg0", Overlay: []string{"10.87.0.0/16", "fd00::/64"}, Exit: true,
		Routes:    []Route{{Name: "lan", CIDRs: []string{"192.168.50.0/24"}}},
		localNets: []string{"2001:db8:1::/64", "203.0.113.0/24"}}
	s, _, _ := f.Script(nil)
	for _, want := range []string{
		`iifname "mg0" ip daddr { 203.0.113.0/24 } counter drop`,
		`iifname "mg0" ip6 daddr { 2001:db8:1::/64 } counter drop`,
		"type filter hook input priority filter",
		`iifname "mg0" ip daddr { 192.168.50.0/24 } accept`,
		`iifname "mg0" ip daddr != { 10.87.0.0/16 } fib daddr type local counter drop`,
		`iifname "mg0" ip6 daddr != { fd00::/64 } fib daddr type local counter drop`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script without %q:\n%s", want, s)
		}
	}
	// The local networks come before the accept of the exit node.
	if strings.Index(s, "203.0.113.0/24 } counter drop") > strings.Index(s, `iifname "mg0" accept`) {
		t.Errorf("the drop of the local networks after the accept:\n%s", s)
	}
}

// TestLocalNetworks: the networks of the routing table of the host: not the default routes, not the routes of the
// Nebula interface, not the routes that are not unicast; a host route is a /32 or a /128.
func TestLocalNetworks(t *testing.T) {
	sys := &fakeSystem{hostRoutes: map[string]string{
		"-4": `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"},{"dst":"192.0.2.0/24","dev":"eth0"},` +
			`{"dst":"10.87.0.0/16","dev":"mg0"},{"dst":"198.51.100.7","dev":"eth1"},{"type":"blackhole","dst":"10.9.0.0/16"}]`,
		"-6": `[{"dst":"default","dev":"eth0"},{"dst":"2001:db8:1::/64","dev":"eth0"},{"dst":"fe80::/64","dev":"eth0"}]`,
	}}
	got, err := localNetworks(context.Background(), sys, "mg0")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, " ") != "192.0.2.0/24 198.51.100.7/32 2001:db8:1::/64 fe80::/64" {
		t.Errorf("local networks %v", got)
	}
}
