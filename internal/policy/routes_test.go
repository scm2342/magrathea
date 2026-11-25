package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// routeModel: the laptop of alice (developers), a guest device, two gateways of the route office (one is a
// device of the user bob), a gateway without an operational certificate for the route lab.
func routeModel() *Model {
	a := netip.MustParseAddr
	pp := netip.MustParsePrefix
	return &Model{APIPort: apiPort, Hosts: []Host{
		{ID: "nod_1", CertName: "n1", Groups: []string{GroupMember}, Operational: true, Server: true, IP4: a("10.87.0.1")},
		{ID: "dev_laptop", Device: "laptop", CertName: "laptop.alice.home.internal", Operational: true,
			Groups: []string{"developers", "u:alice", GroupMember}, IP4: a("10.87.0.20"), IP6: a("fd00::20")},
		{ID: "dev_guest", Device: "guest", CertName: "guest.home.internal", Operational: true,
			Groups: []string{"guests", GroupMember}, IP4: a("10.87.0.21")},
		{ID: "dev_gw1", Device: "gw1", CertName: "gw1.home.internal", Operational: true,
			Groups: []string{"mg:gateway", GroupMember}, IP4: a("10.87.0.31"), IP6: a("fd00::31"),
			UnsafeNetworks: []netip.Prefix{pp("192.168.10.0/24"), pp("fd10::/64")}},
		{ID: "dev_gw2", Device: "gw2", CertName: "gw2.bob.home.internal", Operational: true,
			Groups: []string{"u:bob", GroupMember}, IP4: a("10.87.0.32"), IP6: a("fd00::32"),
			UnsafeNetworks: []netip.Prefix{pp("192.168.10.0/24"), pp("fd10::/64")}},
		{ID: "dev_gw3", Device: "gw3", IP4: a("10.87.0.33")}, // pending
	}, Routes: []Route{
		{Name: "lab", CIDRs: []netip.Prefix{pp("172.20.0.0/16")}, Gateways: []Gateway{{"dev_gw3", 1}}},
		{Name: "office", CIDRs: []netip.Prefix{pp("192.168.10.0/24"), pp("fd10::/64")},
			Gateways: []Gateway{{"dev_gw1", 1}, {"dev_gw2", 3}}},
	}}
}

func compileText(t *testing.T, text string, m *Model) *Output {
	t.Helper()
	p, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Compile(p, m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRouteRulesOnGateways(t *testing.T) {
	m := routeModel()
	out := compileText(t, "allow from group:developers to route:office tcp/443\n", m)
	for _, gw := range []string{"dev_gw1", "dev_gw2"} {
		want := []FirewallRule{
			{Port: "443", Proto: ProtoTCP, Group: "developers", LocalCIDR: "192.168.10.0/24"},
			{Port: "443", Proto: ProtoTCP, Group: "developers", LocalCIDR: "fd10::/64"},
		}
		if got := out.Hosts[gw].Firewall.Inbound; !slices.Equal(got, want) {
			t.Errorf("%s inbound = %v, want %v", gw, got, want)
		}
		if out.Hosts[gw].Tun != nil {
			t.Errorf("%s uses its own route: %+v", gw, out.Hosts[gw].Tun)
		}
	}
	// The laptop gets the routes through both gateways, with the weights and the address of the IP version.
	want := &Tun{UnsafeRoutes: []UnsafeRoute{
		{Route: "192.168.10.0/24", Via: []Via{{"10.87.0.31", 1}, {"10.87.0.32", 3}}},
		{Route: "fd10::/64", Via: []Via{{"fd00::31", 1}, {"fd00::32", 3}}},
	}}
	got := out.Hosts["dev_laptop"].Tun
	if got == nil || !slices.EqualFunc(got.UnsafeRoutes, want.UnsafeRoutes, func(a, b UnsafeRoute) bool {
		return a.Route == b.Route && slices.Equal(a.Via, b.Via)
	}) {
		t.Errorf("laptop tun = %+v, want %+v", got, want)
	}
	yml := string(out.Hosts["dev_laptop"].YAML())
	for _, s := range []string{"unsafe_routes:", "gateway: 10.87.0.32", "weight: 3"} {
		if !strings.Contains(yml, s) {
			t.Errorf("laptop YAML without %q:\n%s", s, yml)
		}
	}
	// The guest has no rule: no route, and no rule on the gateways.
	if out.Hosts["dev_guest"].Tun != nil {
		t.Errorf("guest tun = %+v", out.Hosts["dev_guest"].Tun)
	}
	// A rule to a route does not admit the laptop to the gateway itself (zone view, explain).
	if out.Hosts["dev_gw1"].Admits(m.Hosts[1]) {
		t.Error("gw1 admits the laptop with a local_cidr rule")
	}
	e := Explain(mustParse(t, "allow from group:developers to route:office tcp/443\n"), m, out, "dev_laptop", "dev_gw1", "tcp", 443)
	if e.Allowed {
		t.Errorf("explain laptop -> gw1 = %+v", e)
	}
}

func mustParse(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRouteWarnings(t *testing.T) {
	out := compileText(t, "allow from any to route:lab any\nallow from any to route:gone icmp\n", routeModel())
	want := []string{
		"line 1: route lab has no gateway with an operational certificate",
		"line 2: route gone does not exist; the rule does not apply to it",
	}
	if !slices.Equal(out.Warnings, want) {
		t.Errorf("warnings = %q, want %q", out.Warnings, want)
	}
	for id, hc := range out.Hosts {
		if hc.Tun != nil {
			t.Errorf("%s gets a route: %+v", id, hc.Tun)
		}
	}
}

// TestRouteSources: a device selector and a user selector; a host that is also a destination host of the rule.
func TestRouteSources(t *testing.T) {
	out := compileText(t, "allow from device:guest, user:bob to route:office, group:developers udp/53\n", routeModel())
	if out.Hosts["dev_guest"].Tun == nil {
		t.Error("guest (device selector) has no route")
	}
	if out.Hosts["dev_laptop"].Tun != nil {
		t.Error("laptop (a destination, not a source) has a route")
	}
	if out.Hosts["dev_gw2"].Tun != nil {
		t.Error("gw2 (user bob, a gateway of the route) uses the route")
	}
	if !slices.Contains(out.Hosts["dev_laptop"].Firewall.Inbound, FirewallRule{Port: "53", Proto: ProtoUDP, Host: "guest.home.internal"}) {
		t.Errorf("laptop inbound = %v", out.Hosts["dev_laptop"].Firewall.Inbound)
	}
}

// TestRouteEffects: the grants with local_cidr are in the diff, and the gateway certificates change with the
// networks. A model without routes has the same effects hash as before routes (release 0.6).
func TestRouteEffects(t *testing.T) {
	m := routeModel()
	before := compileText(t, "", m)
	after := compileText(t, "allow from group:developers to route:office icmp\n", m)
	e := Diff(m, before, m, after)
	var added []string
	for _, g := range e.Added {
		added = append(added, g.String())
	}
	want := []string{
		"dev_gw1 accepts group:developers icmp to 192.168.10.0/24", "dev_gw1 accepts group:developers icmp to fd10::/64",
		"dev_gw2 accepts group:developers icmp to 192.168.10.0/24", "dev_gw2 accepts group:developers icmp to fd10::/64",
	}
	if !slices.Equal(added, want) {
		t.Errorf("added = %q", added)
	}
	if !slices.Contains(e.Summary(), "group:developers gets icmp to 192.168.10.0/24 on 2 hosts") {
		t.Errorf("summary = %q", e.Summary())
	}
	m2 := routeModel()
	m2.Hosts[3].UnsafeNetworks = nil
	if e := Diff(m, before, m2, before); !slices.Equal(e.Certs, []string{"dev_gw1"}) {
		t.Errorf("certs = %v", e.Certs)
	}
	g := Grant{Host: "h", Principal: "group:a", Proto: "tcp", Port: "22"}
	if g.key() != "h\x00group:a\x00tcp\x0022" {
		t.Errorf("grant key without local_cidr changed: %q", g.key())
	}
}

// TestGatewayOutbound: with unsafe networks in its certificate, a Nebula rule without local_cidr applies only to
// the overlay addresses of the gateway. The outbound rules of a gateway have local_cidr any, so that traffic from
// the site (with site_connections or routed) can leave; the nftables block of the agent decides (VM test routing).
func TestGatewayOutbound(t *testing.T) {
	m := routeModel()
	m.Hosts[4].StrictOutbound = true // gw2
	out := compileText(t, "allow from device:gw1, device:gw2 to device:laptop icmp\n", m)
	if got, want := out.Hosts["dev_gw1"].Firewall.Outbound, []FirewallRule{{Port: "any", Proto: ProtoAny, Host: "any",
		LocalCIDR: "any"}}; !slices.Equal(got, want) {
		t.Errorf("gw1 outbound = %v, want %v", got, want)
	}
	if got, want := out.Hosts["dev_gw2"].Firewall.Outbound, []FirewallRule{
		{Proto: ProtoICMP, Host: "laptop.alice.home.internal", LocalCIDR: "any"},
		{Port: "4242", Proto: ProtoTCP, Host: "n1", LocalCIDR: "any"},
	}; !slices.Equal(got, want) {
		t.Errorf("gw2 outbound = %v, want %v", got, want)
	}
	if got := out.Hosts["dev_laptop"].Firewall.Outbound; len(got) != 1 || got[0].LocalCIDR != "" {
		t.Errorf("laptop outbound = %v", got)
	}
}
