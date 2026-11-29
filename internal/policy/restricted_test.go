package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestRestrictedDevice (release 0.17, plans/29): an auto-restricted device has only mg:new-device. any does not
// select it (as source or destination); the server nodes accept it at the API port; group:mg:new-device selects
// it; no other mg: group parses. Without a restricted device the nodes have no such rule.
func TestRestrictedDevice(t *testing.T) {
	a := netip.MustParseAddr
	m := &Model{APIPort: apiPort, Restricted: true, Hosts: []Host{
		{ID: "nod_1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true, IP4: a("10.87.0.1")},
		{ID: "dev_web", Device: "web", CertName: "web.home.internal", Operational: true, Groups: []string{"servers", GroupMember},
			IP4: a("10.87.0.20")},
		{ID: "dev_new", Device: "new", CertName: "new.home.internal", Operational: true, Groups: []string{GroupNewDevice},
			IP4: a("10.87.0.21")},
	}}
	out := compileText(t, "allow from any to any icmp\nallow from group:mg:new-device to device:web tcp/80\n", m)
	if in := out.Hosts["dev_new"].Firewall.Inbound; len(in) != 0 {
		t.Errorf("the restricted device has inbound rules: %v", in)
	}
	web := out.Hosts["dev_web"].Firewall.Inbound
	if !slices.Contains(web, FirewallRule{Port: "80", Proto: ProtoTCP, Group: GroupNewDevice}) {
		t.Errorf("group:mg:new-device: web inbound %v", web)
	}
	for _, r := range web {
		if r.Group == GroupNewDevice && r.Proto == ProtoICMP {
			t.Errorf("any selects the restricted device: %v", r)
		}
	}
	if n := out.Hosts["nod_1"].Firewall.Inbound; !slices.Contains(n, FirewallRule{Port: "4242", Proto: ProtoTCP, Group: GroupNewDevice}) {
		t.Errorf("the API invariant for mg:new-device: %v", n)
	}
	m.Restricted = false
	m.Hosts = m.Hosts[:2]
	out = compileText(t, "allow from any to any icmp\n", m)
	for _, r := range out.Hosts["nod_1"].Firewall.Inbound {
		if r.Group == GroupNewDevice {
			t.Errorf("a node rule for mg:new-device without a restricted device: %v", r)
		}
	}
	if _, err := Parse("allow from group:mg:member to any icmp\n"); err == nil || !strings.Contains(err.Error(), "DNS label") {
		t.Errorf("group:mg:member parses: %v", err)
	}
}
