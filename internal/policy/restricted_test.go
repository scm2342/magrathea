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

// TestRestrictedDeviceByName (S-114, SR-2026-12-04b): a device selector does not reach a host whose only group is
// mg:new-device (auto-restricted) or mg:restricted (the gate of the documents), as source or destination: these hosts
// reach only the server nodes (for mg:new-device, group:mg:new-device stays the way of the policy).
func TestRestrictedDeviceByName(t *testing.T) {
	a := netip.MustParseAddr
	m := &Model{APIPort: apiPort, Restricted: true, Consent: true, Fixes035: true, Hosts: []Host{
		{ID: "nod_1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true, IP4: a("10.87.0.1")},
		{ID: "dev_web", Device: "web", CertName: "web.home.internal", Operational: true, Groups: []string{GroupMember},
			IP4: a("10.87.0.20")},
		{ID: "dev_new", Device: "new", CertName: "new.home.internal", Operational: true, Groups: []string{GroupNewDevice},
			IP4: a("10.87.0.21")},
		{ID: "dev_rst", Device: "rst", CertName: "rst.home.internal", Operational: true, Groups: []string{GroupRestricted},
			IP4: a("10.87.0.22")},
	}}
	out := compileText(t, "allow from device:new to device:web tcp/81\nallow from device:rst to device:web tcp/82\n"+
		"allow from device:web to device:new tcp/83\nallow from device:web to device:rst tcp/84\n", m)
	for _, r := range out.Hosts["dev_web"].Firewall.Inbound {
		if r.Host == "new.home.internal" || r.Host == "rst.home.internal" {
			t.Errorf("a restricted device reaches web by its name: %v", r)
		}
	}
	for _, id := range []string{"dev_new", "dev_rst"} {
		if in := out.Hosts[id].Firewall.Inbound; len(in) != 0 {
			t.Errorf("%s has inbound rules by its name: %v", id, in)
		}
	}
	if n := out.Hosts["nod_1"].Firewall.Inbound; !slices.Contains(n, FirewallRule{Port: "4242", Proto: ProtoTCP, Group: GroupRestricted}) {
		t.Errorf("the API invariant for mg:restricted: %v", n)
	}
	// Before the gate check/fixes-0.35, mg:new-device keeps the old output (a node of 0.34 compiles the same).
	m.Fixes035 = false
	out = compileText(t, "allow from device:web to device:new tcp/83\n", m)
	if in := out.Hosts["dev_new"].Firewall.Inbound; len(in) != 1 {
		t.Errorf("before the gate: %v", in)
	}
}

// TestServiceDeviceGroup (plan 56 §11.1): the device of a Kubernetes Service has mg:service in place of mg:member. any as a
// destination selects it, any as a source does not; the server nodes accept it at the API port; a host with
// mg:service and mg:member, or a server node with mg:service, is an error.
func TestServiceDeviceGroup(t *testing.T) {
	a := netip.MustParseAddr
	m := &Model{APIPort: apiPort, Services: true, Fixes035: true, Hosts: []Host{
		{ID: "nod_1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true, IP4: a("10.87.0.1")},
		{ID: "dev_web", Device: "web", CertName: "web.home.internal", Operational: true, Groups: []string{GroupMember},
			IP4: a("10.87.0.20")},
		{ID: "dev_svc", Device: "gitlab.dev.prod", CertName: "gitlab.dev.prod.home.internal", Operational: true,
			Groups: []string{"k8s-prod", GroupService}, IP4: a("10.87.0.30")},
	}}
	out := compileText(t, "allow from any to any tcp/443\nallow from device:web to device:gitlab.dev.prod tcp/22\n", m)
	svc := out.Hosts["dev_svc"].Firewall.Inbound
	for _, want := range []FirewallRule{{Port: "443", Proto: ProtoTCP, Group: GroupMember}, {Port: "22", Proto: ProtoTCP, Host: "web.home.internal"}} {
		if !slices.Contains(svc, want) {
			t.Errorf("the Service device: no %v in %v", want, svc)
		}
	}
	for _, r := range out.Hosts["dev_web"].Firewall.Inbound {
		if r.Group == GroupService || r.Host == "gitlab.dev.prod.home.internal" {
			t.Errorf("any as a source selects the Service device: %v", r)
		}
	}
	if n := out.Hosts["nod_1"].Firewall.Inbound; !slices.Contains(n, FirewallRule{Port: "4242", Proto: ProtoTCP, Group: GroupService}) {
		t.Errorf("the API invariant for mg:service: %v", n)
	}
	m.Services = false
	out = compileText(t, "allow from any to any tcp/443\n", m)
	for _, r := range out.Hosts["nod_1"].Firewall.Inbound {
		if r.Group == GroupService {
			t.Errorf("a node rule for mg:service without a cluster: %v", r)
		}
	}
	m.Hosts[2].Groups = []string{GroupMember, GroupService}
	if _, err := Compile(mustParse(t, "allow from any to any icmp\n"), m); err == nil || !strings.Contains(err.Error(), GroupService) {
		t.Errorf("mg:service with mg:member: %v", err)
	}
}
