package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// wireGuardModel: routeModel with the bridge home (its identity dev_wgb on the device gw1), the peers phone (groups
// none) and tab (groups inherit: developers and u:alice), and a NAS without the device feature firewall-cidr.
func wireGuardModel() *Model {
	a := netip.MustParseAddr
	pp := netip.MustParsePrefix
	m := routeModel()
	for i := range m.Hosts {
		m.Hosts[i].FirewallCIDR = true
	}
	m.Hosts = append(m.Hosts,
		Host{ID: "wgb_home", Bridge: "home", CertName: "home.wireguard.home.internal", Operational: true,
			Groups: []string{GroupWireGuardBridge}, IP4: a("10.87.0.40"), IP6: a("fd00::40"),
			UnsafeNetworks: []netip.Prefix{pp("10.99.0.0/24"), pp("fd99::/64")}, FirewallCIDR: true},
		Host{ID: "dev_nas", Device: "nas", CertName: "nas.home.internal", Operational: true,
			Groups: []string{"storage", GroupMember}, IP4: a("10.87.0.50")})
	m.Bridges = []Bridge{{Name: "home", HostID: "wgb_home", Pool4: pp("10.99.0.0/24"), Pool6: pp("fd99::/64")}}
	m.Peers = []Peer{
		{ID: "wgp_phone", Name: "phone", Bridge: "home", IP4: a("10.99.0.2"), IP6: a("fd99::2")},
		{ID: "wgp_tab", Name: "tab", Bridge: "home", Groups: []string{"developers", "u:alice"}, IP4: a("10.99.0.3"),
			IP6: a("fd99::3")},
	}
	return m
}

// TestWireGuardSources (plan 58 §3, ADR-0090): a peer as a source. The destination has a cidr rule for the addresses
// of the peer (the pool for wireguard:<bridge>); the bridge identity has the same rule outbound with local_cidr; the
// destination gets the route to the pool through the bridge identity with the MTU 1280. any does not select a peer.
func TestWireGuardSources(t *testing.T) {
	out := compileText(t, `allow from wireguard:home to device:laptop tcp/22
allow from group:developers to device:guest tcp/80
allow from any to device:gw2 tcp/443
`, wireGuardModel())
	laptop, guest, gw2 := out.Hosts["dev_laptop"], out.Hosts["dev_guest"], out.Hosts["dev_gw2"]
	wantIn := func(hc *HostConfig, want ...FirewallRule) {
		t.Helper()
		for _, r := range want {
			if !slices.Contains(hc.Firewall.Inbound, r) {
				t.Errorf("inbound %v does not have %v", hc.Firewall.Inbound, r)
			}
		}
	}
	wantIn(laptop, FirewallRule{Port: "22", Proto: ProtoTCP, CIDR: "10.99.0.0/24"},
		FirewallRule{Port: "22", Proto: ProtoTCP, CIDR: "fd99::/64"})
	wantIn(guest, FirewallRule{Port: "80", Proto: ProtoTCP, Group: "developers"},
		FirewallRule{Port: "80", Proto: ProtoTCP, CIDR: "10.99.0.3/32"},
		FirewallRule{Port: "80", Proto: ProtoTCP, CIDR: "fd99::3/128"})
	for _, r := range slices.Concat(guest.Firewall.Inbound, gw2.Firewall.Inbound) {
		if strings.HasPrefix(r.CIDR, "10.99.0.2") || strings.HasPrefix(r.CIDR, "fd99::2") {
			t.Errorf("the peer phone (groups none) is a source of %v", r)
		}
	}
	for _, r := range gw2.Firewall.Inbound {
		if r.CIDR != "" {
			t.Errorf("any selects a peer: %v", r)
		}
	}
	bridge := out.Hosts["wgb_home"]
	wantOut := []FirewallRule{
		{Port: "80", Proto: ProtoTCP, Host: "guest.home.internal", LocalCIDR: "10.99.0.3/32"},
		{Port: "80", Proto: ProtoTCP, Host: "guest.home.internal", LocalCIDR: "fd99::3/128"},
		{Port: "22", Proto: ProtoTCP, Host: "laptop.alice.home.internal", LocalCIDR: "10.99.0.0/24"},
		{Port: "22", Proto: ProtoTCP, Host: "laptop.alice.home.internal", LocalCIDR: "fd99::/64"},
	}
	if got := bridge.Firewall.Outbound; !slices.Equal(got, wantOut) {
		t.Errorf("bridge outbound\n got %v\nwant %v", got, wantOut)
	}
	if len(bridge.Firewall.Inbound) != 0 {
		t.Errorf("bridge inbound: %v", bridge.Firewall.Inbound)
	}
	wantRoutes := []UnsafeRoute{
		{Route: "10.99.0.0/24", Via: []Via{{Gateway: "10.87.0.40", Weight: 1}}, MTU: 1280},
		{Route: "fd99::/64", Via: []Via{{Gateway: "fd00::40", Weight: 1}}, MTU: 1280},
	}
	for _, id := range []string{"dev_laptop", "dev_guest"} {
		if tun := out.Hosts[id].Tun; tun == nil || !slices.EqualFunc(tun.UnsafeRoutes, wantRoutes, routeEqual) {
			t.Errorf("%s routes: %+v", id, tun)
		}
	}
	if out.Hosts["dev_gw2"].Tun != nil {
		t.Errorf("gw2 has a route to the peers: %+v", out.Hosts["dev_gw2"].Tun)
	}
}

func routeEqual(a, b UnsafeRoute) bool {
	return a.Route == b.Route && a.MTU == b.MTU && slices.Equal(a.Via, b.Via)
}

// TestWireGuardDestinations: a peer as a destination. The bridge identity has the inbound rule with local_cidr = the
// peer; the source gets the route to the pool.
func TestWireGuardDestinations(t *testing.T) {
	m := wireGuardModel()
	out := compileText(t, "allow from device:laptop to wireguard:home icmp\nallow from group:guests to user:alice tcp/8080\n",
		m)
	bridge := out.Hosts["wgb_home"]
	laptop, guest, gw1 := m.Hosts[1], m.Hosts[2], m.Hosts[3]
	if !bridge.AdmitsAt(laptop, m.Peers[0].IP4) || !bridge.AdmitsAt(guest, m.Peers[1].IP4) ||
		bridge.AdmitsAt(guest, m.Peers[0].IP4) || bridge.AdmitsAt(gw1, m.Peers[1].IP4) {
		t.Error("AdmitsAt: the zone views of the peers")
	}
	want := []FirewallRule{
		{Port: "8080", Proto: ProtoTCP, Group: "guests", LocalCIDR: "10.99.0.3/32"},
		{Port: "8080", Proto: ProtoTCP, Group: "guests", LocalCIDR: "fd99::3/128"},
		{Proto: ProtoICMP, Host: "laptop.alice.home.internal", LocalCIDR: "10.99.0.0/24"},
		{Proto: ProtoICMP, Host: "laptop.alice.home.internal", LocalCIDR: "fd99::/64"},
	}
	if got := out.Hosts["wgb_home"].Firewall.Inbound; !slices.Equal(got, want) {
		t.Errorf("bridge inbound\n got %v\nwant %v", got, want)
	}
	if len(out.Hosts["wgb_home"].Firewall.Outbound) != 0 {
		t.Errorf("bridge outbound: %v", out.Hosts["wgb_home"].Firewall.Outbound)
	}
	for _, id := range []string{"dev_laptop", "dev_guest"} {
		if tun := out.Hosts[id].Tun; tun == nil || len(tun.UnsafeRoutes) != 2 || tun.UnsafeRoutes[0].MTU != 1280 {
			t.Errorf("%s routes: %+v", id, tun)
		}
	}
}

// TestWireGuardRoutes: a peer reaches a route of plan 24. The gateways get the rule with cidr = the peer and
// local_cidr = the network of the same family, and the route back to the pool; the bridge identity gets the route of
// the site and the outbound rule.
func TestWireGuardRoutes(t *testing.T) {
	out := compileText(t, "allow from wireguard:home to route:office tcp/443\n", wireGuardModel())
	for _, gw := range []string{"dev_gw1", "dev_gw2"} {
		want := []FirewallRule{
			{Port: "443", Proto: ProtoTCP, CIDR: "10.99.0.0/24", LocalCIDR: "192.168.10.0/24"},
			{Port: "443", Proto: ProtoTCP, CIDR: "fd99::/64", LocalCIDR: "fd10::/64"},
		}
		if got := out.Hosts[gw].Firewall.Inbound; !slices.Equal(got, want) {
			t.Errorf("%s inbound\n got %v\nwant %v", gw, got, want)
		}
		if tun := out.Hosts[gw].Tun; tun == nil || len(tun.UnsafeRoutes) != 2 || tun.UnsafeRoutes[0].Route != "10.99.0.0/24" {
			t.Errorf("%s routes: %+v", gw, tun)
		}
	}
	bridge := out.Hosts["wgb_home"]
	wantOut := []FirewallRule{
		{Port: "443", Proto: ProtoTCP, CIDR: "192.168.10.0/24", LocalCIDR: "10.99.0.0/24"},
		{Port: "443", Proto: ProtoTCP, CIDR: "fd10::/64", LocalCIDR: "fd99::/64"},
	}
	if got := bridge.Firewall.Outbound; !slices.Equal(got, wantOut) {
		t.Errorf("bridge outbound\n got %v\nwant %v", got, wantOut)
	}
	if bridge.Tun == nil || len(bridge.Tun.UnsafeRoutes) != 2 || bridge.Tun.UnsafeRoutes[0].Route != "192.168.10.0/24" {
		t.Errorf("bridge routes: %+v", bridge.Tun)
	}
}

// TestWireGuardBridgeIdentity: the bridge identity never has a rule without local_cidr or with local_cidr any, and no
// default outbound rule, also with a policy without peers; peer to peer and exits for peers are not in the first
// release (warnings); a host without the device feature firewall-cidr gets no rule and no route of a peer (warning).
func TestWireGuardBridgeIdentity(t *testing.T) {
	for _, text := range []string{"", "allow from any to any any\n",
		"allow from wireguard:home to wireguard:home any\nallow from wireguard:home to any any\n" +
			"allow from user:alice to any tcp/1-65535\nallow from any to user:alice any\n"} {
		out := compileText(t, text, wireGuardModel())
		hc := out.Hosts["wgb_home"]
		for _, r := range slices.Concat(hc.Firewall.Inbound, hc.Firewall.Outbound) {
			if r.LocalCIDR == "" || r.LocalCIDR == "any" || r.Host == "any" || r.Group == "any" {
				t.Errorf("%q: bridge rule %v", text, r)
			}
		}
		if err := CheckBridge(hc, wireGuardModel().Hosts[len(wireGuardModel().Hosts)-2].UnsafeNetworks); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
	out := compileText(t, "allow from wireguard:home to wireguard:home any\nallow from wireguard:home to exit:x any\n"+
		"allow from wireguard:home to device:nas tcp/445\n", wireGuardModel())
	w := strings.Join(out.Warnings, "\n")
	for _, s := range []string{"between two WireGuard peers", "nas", "firewall-cidr"} {
		if !strings.Contains(w, s) {
			t.Errorf("warnings %q without %q", w, s)
		}
	}
	if nas := out.Hosts["dev_nas"]; len(nas.Firewall.Inbound) != 0 || nas.Tun != nil {
		t.Errorf("nas without the feature: %+v", nas)
	}
	// CheckBridge refuses the rules that the compiler never makes.
	pools := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}
	for _, r := range []FirewallRule{{Proto: ProtoAny, Port: "any", Host: "any"},
		{Proto: ProtoAny, Port: "any", Group: "developers", LocalCIDR: "any"},
		{Proto: ProtoAny, Port: "any", Group: "developers", LocalCIDR: "10.98.0.1/32"}} {
		hc := &HostConfig{}
		hc.Firewall.Outbound = []FirewallRule{r}
		if CheckBridge(hc, pools) == nil {
			t.Errorf("CheckBridge accepts %v", r)
		}
	}
}

// TestWireGuardCheck: wireguard:<bridge> is a selector of sources and destinations, and Check knows the bridges.
func TestWireGuardCheck(t *testing.T) {
	p, err := Parse("allow from wireguard:home to wireguard:office tcp/22\n")
	if err != nil {
		t.Fatal(err)
	}
	err = p.Check(Names{Bridges: map[string]bool{"home": true}})
	if err == nil || !strings.Contains(err.Error(), "wireguard:office does not exist") {
		t.Errorf("Check: %v", err)
	}
	if !p.UsesWireGuard() {
		t.Error("UsesWireGuard: false")
	}
}

// TestReachesAt (plan 58 §5): the DNS view of a peer has the hosts that the outbound rules of the bridge identity let
// the peer reach (local_cidr = the peer or the pool).
func TestReachesAt(t *testing.T) {
	m := wireGuardModel()
	out := compileText(t, "allow from wireguard:home to device:laptop tcp/22\n", m)
	bridge := out.Hosts["wgb_home"]
	laptop, gw1 := m.Hosts[1], m.Hosts[3]
	if !bridge.ReachesAt(laptop, m.Peers[0].IP4) || !bridge.ReachesAt(laptop, m.Peers[1].IP4) ||
		bridge.ReachesAt(gw1, m.Peers[0].IP4) || bridge.ReachesAt(laptop, netip.MustParseAddr("10.98.0.2")) {
		t.Error("ReachesAt")
	}
}

// TestBridgesShare (S-414): two bridges do not share a pool, and the identity of a bridge has its own address.
func TestBridgesShare(t *testing.T) {
	pp := netip.MustParsePrefix
	office := func(ip4 string, p4, p6 string) *Model {
		m := wireGuardModel()
		m.Hosts = append(m.Hosts, Host{ID: "wgb_office", Bridge: "office", CertName: "office.wireguard.home.internal",
			Operational: true, Groups: []string{GroupWireGuardBridge}, IP4: netip.MustParseAddr(ip4),
			IP6: netip.MustParseAddr("fd00::41"), UnsafeNetworks: []netip.Prefix{pp(p4), pp(p6)}, FirewallCIDR: true})
		m.Bridges = append(m.Bridges, Bridge{Name: "office", HostID: "wgb_office", Pool4: pp(p4), Pool6: pp(p6)})
		return m
	}
	if err := validateBridges(office("10.87.0.41", "10.99.1.0/24", "fd99:0:0:1::/64")); err != nil {
		t.Fatalf("two separate bridges: %v", err)
	}
	for name, m := range map[string]*Model{
		"one pool4":     office("10.87.0.41", "10.99.0.0/24", "fd99:0:0:1::/64"),
		"one pool6":     office("10.87.0.41", "10.99.1.0/24", "fd99::/64"),
		"one address":   office("10.87.0.40", "10.99.1.0/24", "fd99:0:0:1::/64"),
		"a nas address": office("10.87.0.50", "10.99.1.0/24", "fd99:0:0:1::/64"),
	} {
		if err := validateBridges(m); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// TestPeersBothSides (S-428): a rule with peers on both sides still gives the other sources of the rule the access to
// the peers (the traffic between two peers stays impossible, with a warning).
func TestPeersBothSides(t *testing.T) {
	one := compileText(t, "allow from device:laptop to wireguard:home tcp/22\n", wireGuardModel())
	both := compileText(t, "allow from wireguard:home, device:laptop to wireguard:home tcp/22\n", wireGuardModel())
	// user:alice also selects the peer tab (groups inherit): peers on both sides, and the laptop of alice reaches them.
	alice := compileText(t, "allow from user:alice to wireguard:home tcp/22\n", wireGuardModel())
	if len(alice.Hosts["wgb_home"].Firewall.Inbound) == 0 || alice.Hosts["dev_laptop"].Tun == nil {
		t.Errorf("user:alice to the peers: the bridge %+v, the laptop %+v", alice.Hosts["wgb_home"].Firewall,
			alice.Hosts["dev_laptop"].Tun)
	}
	want := one.Hosts["wgb_home"].Firewall.Inbound
	if len(want) == 0 {
		t.Fatal("no inbound rules of the bridge identity for the laptop")
	}
	got := both.Hosts["wgb_home"].Firewall.Inbound
	for _, r := range want {
		if !slices.Contains(got, r) {
			t.Errorf("the rule with peers on both sides has no %+v (has %+v)", r, got)
		}
	}
	for id, h := range one.Hosts {
		if h.Tun != nil && (both.Hosts[id].Tun == nil || len(both.Hosts[id].Tun.UnsafeRoutes) < len(h.Tun.UnsafeRoutes)) {
			t.Errorf("host %s: the routes to the pool %+v, with peers on both sides %+v", id, h.Tun, both.Hosts[id].Tun)
		}
	}
	if w := strings.Join(both.Warnings, "\n"); !strings.Contains(w, "between two WireGuard peers") {
		t.Errorf("no warning for the traffic between two peers: %q", w)
	}
}
