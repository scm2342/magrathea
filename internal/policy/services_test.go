package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// TestDeviceServiceGroup (plan 61 §3, §7.1, R-01): the identity of a service of a device has the groups of the
// service and mg:device-service. any does not select it as a destination (unlike mg:service) or as a source; a group of
// the service and its device name select it; it gets no rule of the invariants, and the server nodes do not accept
// mg:device-service at the API port. A service identity with another system group, mg:device-service on another host,
// or an identity without it is an error.
func TestDeviceServiceGroup(t *testing.T) {
	a := netip.MustParseAddr
	m := &Model{APIPort: apiPort, Services: true, Fixes035: true, Hosts: []Host{
		{ID: "nod_1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true, IP4: a("10.87.0.1")},
		{ID: "dev_laptop", Device: "laptop", CertName: "laptop.alice.home.internal", Operational: true,
			Groups: []string{GroupMember, "dev", "u:alice"}, IP4: a("10.87.0.20")},
		{ID: "dev_web1", Device: "web1", CertName: "web1.home.internal", Operational: true,
			Groups: []string{GroupMember, "web"}, IP4: a("10.87.0.21")},
		{ID: "dsi_1", Device: "gitlab.web1", CertName: "gitlab.web1.home.internal", Operational: true, Service: "dsv_1",
			Groups: []string{"share-git", GroupDeviceService}, IP4: a("10.87.0.30")},
	}}
	out := compileText(t, "allow from any to any tcp/443\nallow from group:dev to group:share-git tcp/80\n"+
		"allow from device:laptop to device:gitlab.web1 tcp/22\n", m)
	got := out.Hosts["dsi_1"].Firewall.Inbound
	want := []FirewallRule{{Port: "80", Proto: ProtoTCP, Group: "dev"},
		{Port: "22", Proto: ProtoTCP, Host: "laptop.alice.home.internal"}}
	if !slices.Equal(got, want) {
		t.Errorf("the service identity: %v, want %v", got, want)
	}
	for id, hc := range out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Group == GroupDeviceService || r.Host == "gitlab.web1.home.internal" || r.Group == "share-git" {
				t.Errorf("%s: a rule with the service identity as a source: %v", id, r)
			}
		}
	}
	if !out.Hosts["dev_laptop"].Firewall.Outbound[0].matchesHost(m.Hosts[3]) {
		t.Errorf("outbound of the laptop: %v", out.Hosts["dev_laptop"].Firewall.Outbound)
	}
	for _, bad := range []struct {
		edit func(*Host)
		want string
	}{
		{func(h *Host) { h.Groups = []string{"share-git"} }, GroupDeviceService},
		{func(h *Host) { h.Groups = append(h.Groups, GroupMember) }, "only the groups of the service"},
		{func(h *Host) { h.Groups = append(h.Groups, "u:alice") }, "only the groups of the service"},
		{func(h *Host) { h.Service = "" }, GroupDeviceService},
	} {
		c := *m
		c.Hosts = slices.Clone(m.Hosts)
		c.Hosts[3].Groups = slices.Clone(m.Hosts[3].Groups)
		bad.edit(&c.Hosts[3])
		if _, err := Compile(mustParse(t, "allow from any to any icmp\n"), &c); err == nil ||
			!strings.Contains(err.Error(), bad.want) {
			t.Errorf("%v: %v", c.Hosts[3], err)
		}
	}
}
