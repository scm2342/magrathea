package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// repairModel is a network with a server node, a restricted device rst with two destinations for the repair (the
// device mdm and the device of a Kubernetes Service), a peer and a second restricted device without destinations.
func repairModel(strict bool) *Model {
	a := netip.MustParseAddr
	return &Model{APIPort: apiPort, Consent: true, Fixes035: true, Services: true, Hosts: []Host{
		{ID: "nod_1", Node: "n1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true,
			IP4: a("10.87.0.1")},
		{ID: "dev_mdm", Device: "mdm", CertName: "mdm.home.internal", Operational: true,
			Groups: []string{GroupMember, "servers"}, IP4: a("10.87.0.20")},
		{ID: "dev_k8s", Device: "api-mdm", CertName: "api-mdm.home.internal", Operational: true,
			Groups: []string{GroupService}, IP4: a("10.87.0.21")},
		{ID: "dev_peer", Device: "peer", CertName: "peer.home.internal", Operational: true,
			Groups: []string{GroupMember, "servers"}, IP4: a("10.87.0.22")},
		{ID: "dev_rst", Device: "rst", CertName: "rst.home.internal", Operational: true, StrictOutbound: strict,
			Groups: []string{GroupRestricted}, IP4: a("10.87.0.23"), Repairs: []Repair{
				{To: "dev_mdm", Proto: ProtoTCP, Ports: []uint32{443, 8443}}, {To: "dev_k8s", Proto: ProtoUDP, Ports: []uint32{53}}}},
		{ID: "dev_rst2", Device: "rst2", CertName: "rst2.home.internal", Operational: true,
			Groups: []string{GroupRestricted}, IP4: a("10.87.0.24")},
	}}
}

// TestRepairDestinations (plan 79 §4.8): a device that only gatekeepers restrict reaches its destinations at their
// ports, by its certificate name, and nothing else; no other host gets a rule from it, and a restricted device without
// destinations reaches only the server nodes.
func TestRepairDestinations(t *testing.T) {
	out := compileText(t, "allow from any to any icmp\nallow from group:servers to group:servers tcp/22\n", repairModel(false))
	want := map[string][]FirewallRule{
		"dev_mdm": {{Port: "443", Proto: ProtoTCP, Host: "rst.home.internal"}, {Port: "8443", Proto: ProtoTCP, Host: "rst.home.internal"}},
		"dev_k8s": {{Port: "53", Proto: ProtoUDP, Host: "rst.home.internal"}},
	}
	for id, hc := range out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Host == "rst.home.internal" || r.Host == "rst2.home.internal" || r.Group == GroupRestricted && id != "nod_1" {
				if !slices.Contains(want[id], r) {
					t.Errorf("%s accepts a restricted device: %v", id, r)
				}
			}
		}
	}
	for id, rules := range want {
		for _, r := range rules {
			if !slices.Contains(out.Hosts[id].Firewall.Inbound, r) {
				t.Errorf("%s: no rule %v in %v", id, r, out.Hosts[id].Firewall.Inbound)
			}
		}
	}
	m := repairModel(false)
	rst := Host{}
	for _, h := range m.Hosts {
		if h.ID == "dev_rst" {
			rst = h
		}
	}
	for _, c := range []struct {
		to, proto string
		port      int
		ok        bool
	}{{"dev_mdm", ProtoTCP, 443, true}, {"dev_mdm", ProtoTCP, 22, false}, {"dev_mdm", ProtoUDP, 443, false},
		{"dev_k8s", ProtoUDP, 53, true}, {"dev_peer", ProtoTCP, 443, false}, {"dev_peer", ProtoICMP, 0, false},
		{"nod_1", ProtoTCP, apiPort, true}} {
		if got := out.Hosts[c.to].AdmitsPort(rst, c.proto, c.port); got != c.ok {
			t.Errorf("rst to %s %s/%d: %v, want %v", c.to, c.proto, c.port, got, c.ok)
		}
	}
	if in := out.Hosts["dev_rst"].Firewall.Inbound; len(in) != 0 {
		t.Errorf("the restricted device has inbound rules: %v", in)
	}

	// Strict outbound: the outbound rules of the restricted device are the API and its destinations.
	out = compileText(t, "allow from any to any icmp\n", repairModel(true))
	var got []string
	for _, r := range out.Hosts["dev_rst"].Firewall.Outbound {
		got = append(got, r.String())
	}
	if w := []string{"host:api-mdm.home.internal udp/53", "host:mdm.home.internal tcp/443",
		"host:mdm.home.internal tcp/8443", "host:n1 tcp/4242"}; !slices.Equal(got, w) {
		t.Errorf("strict outbound of the restricted device: %v, want %v", got, w)
	}
}

// TestRepairNotForOthers (plan 79 §4.8): the compiler gives destinations only to an operational device with only
// mg:restricted (the model refuses others), and never makes a rule on a server node, a restricted host or a host without
// an operational certificate.
func TestRepairNotForOthers(t *testing.T) {
	for _, c := range []struct {
		name string
		mod  func(h *Host)
	}{
		{"a free device", func(h *Host) { h.Groups = []string{GroupMember} }},
		{"an auto-restricted device", func(h *Host) { h.Groups = []string{GroupNewDevice} }},
		{"a device with mg:restricted and a group", func(h *Host) { h.Groups = []string{GroupRestricted, "x"} }},
		{"a device without an operational certificate", func(h *Host) { h.Operational, h.Groups, h.CertName = false, nil, "" }},
		{"another protocol", func(h *Host) { h.Repairs = []Repair{{To: "dev_mdm", Proto: ProtoICMP, Ports: []uint32{1}}} }},
		{"port 0", func(h *Host) { h.Repairs = []Repair{{To: "dev_mdm", Proto: ProtoTCP, Ports: []uint32{0}}} }},
		{"no port", func(h *Host) { h.Repairs = []Repair{{To: "dev_mdm", Proto: ProtoTCP}} }},
		{"port 65536", func(h *Host) { h.Repairs = []Repair{{To: "dev_mdm", Proto: ProtoTCP, Ports: []uint32{65536}}} }},
	} {
		m := repairModel(false)
		for i := range m.Hosts {
			if m.Hosts[i].ID == "dev_rst" {
				c.mod(&m.Hosts[i])
			}
		}
		if _, err := Compile(&Policy{}, m); err == nil || !strings.Contains(err.Error(), "repair") {
			t.Errorf("%s with destinations: %v", c.name, err)
		}
	}
	m := repairModel(false)
	for i := range m.Hosts {
		switch m.Hosts[i].ID {
		case "dev_rst":
			m.Hosts[i].Repairs = []Repair{{To: "nod_1", Proto: ProtoTCP, Ports: []uint32{22}},
				{To: "dev_rst2", Proto: ProtoTCP, Ports: []uint32{22}}, {To: "dev_gone", Proto: ProtoTCP, Ports: []uint32{22}},
				{To: "dev_peer", Proto: ProtoTCP, Ports: []uint32{22}}, {To: "dev_rst", Proto: ProtoTCP, Ports: []uint32{22}}}
		case "dev_peer":
			m.Hosts[i].Operational, m.Hosts[i].Groups, m.Hosts[i].CertName = false, nil, ""
		}
	}
	out, err := Compile(&Policy{}, m)
	if err != nil {
		t.Fatal(err)
	}
	for id, hc := range out.Hosts {
		for _, r := range hc.Firewall.Inbound {
			if r.Host == "rst.home.internal" {
				t.Errorf("%s accepts the restricted device: %v", id, r)
			}
		}
	}
}

// BenchmarkRepairCompile (plan 79 §4.8): 1000 restricted devices with 8 destinations each in a network of 2000
// devices.
func BenchmarkRepairCompile(b *testing.B) {
	m := &Model{APIPort: apiPort, Consent: true, Fixes035: true}
	m.Hosts = append(m.Hosts, Host{ID: "nod_1", Node: "n1", CertName: "n1", Groups: []string{GroupMember},
		Operational: true, Server: true})
	for i := range 8 {
		m.Hosts = append(m.Hosts, Host{ID: fmt.Sprintf("dev_d%d", i), Device: fmt.Sprintf("d%d", i),
			CertName: fmt.Sprintf("d%d.home.internal", i), Operational: true, Groups: []string{GroupMember, "repair"}})
	}
	for i := range 2000 {
		h := Host{ID: fmt.Sprintf("dev_%05d", i), Device: fmt.Sprintf("h%d", i), CertName: fmt.Sprintf("h%d.home.internal", i),
			Operational: true, Groups: []string{GroupMember, "staff"}}
		if i < 1000 {
			h.Groups = []string{GroupRestricted}
			for j := range 8 {
				h.Repairs = append(h.Repairs, Repair{To: fmt.Sprintf("dev_d%d", j), Proto: ProtoTCP, Ports: []uint32{443, 8443}})
			}
		}
		m.Hosts = append(m.Hosts, h)
	}
	p, err := Parse("allow from group:staff to group:repair tcp/443\nallow from any to any icmp\n")
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		out, err := Compile(p, m)
		if err != nil {
			b.Fatal(err)
		}
		if n := len(out.Hosts["dev_d0"].Firewall.Inbound); n < 2000 {
			b.Fatalf("the destination has %d rules", n)
		}
	}
}
