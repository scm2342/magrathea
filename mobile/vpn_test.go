package mobile

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/scm2342/magrathea/internal/zone"
)

// h1 is the VPN of the field finding of 2026-12-21 (plan 28, H1): the overlay and an unsafe route to the home LAN,
// no exit node.
func h1() *vpnSettings {
	return &vpnSettings{
		Routes: []string{"10.87.0.0/16", "192.168.0.0/16"},
		unsafe: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
	}
}

// TestQ534ConnectedNetworkWins (question 534): without an exit node, a connected network of the underlay that is more
// specific than an unsafe route stays on the underlay (the rule of Linux: the longer prefix wins). An equal or
// shorter network, a network in the overlay and a network outside the routes do not change the VPN.
func TestQ534ConnectedNetworkWins(t *testing.T) {
	v := h1()
	v.excludeConnected([]netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"), // the work Wi-Fi: inside the unsafe route
		netip.MustParsePrefix("10.87.5.0/24"),   // inside the overlay: stays in the tunnel
		netip.MustParsePrefix("172.16.0.0/24"),  // outside the routes
		netip.MustParsePrefix("fe80::/64"),      // link-local
	})
	if !slices.Equal(v.Excluded, []string{"192.168.1.0/24"}) {
		t.Fatalf("excluded %v", v.Excluded)
	}
	for addr, want := range map[string]bool{
		"192.168.1.1": false, // the DNS server of the work Wi-Fi
		"192.168.2.1": true,  // the home LAN
		"10.87.5.1":   true,  // the overlay
	} {
		if got := v.inTunnel(netip.MustParseAddr(addr)); got != want {
			t.Errorf("inTunnel(%s) = %v", addr, got)
		}
	}

	// The same network as the route: the admin wants it in the tunnel.
	v = h1()
	v.excludeConnected([]netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")})
	if len(v.Excluded) != 0 {
		t.Fatalf("excluded %v", v.Excluded)
	}

	// The full tunnel does not change (no leak past the exit node; the local networks are its own setting).
	v = h1()
	v.Routes = append(v.Routes, "0.0.0.0/0", "::/0")
	v.Exit = "exit1"
	v.excludeConnected([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	if len(v.Excluded) != 0 {
		t.Fatalf("full tunnel: excluded %v", v.Excluded)
	}
}

// TestQ534UnderlayDNS (question 534, H1): the DNS server of the work Wi-Fi in a connected network inside an unsafe
// route gets the queries on the underlay, not through Nebula (before: each name timed out).
func TestQ534UnderlayDNS(t *testing.T) {
	v := h1()
	v.excludeConnected([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	r := newResolver()
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"}},
		[]netip.Addr{netip.MustParseAddr("10.87.0.1")}, v.inTunnel)
	r.setUpstream([]string{"192.168.1.1"})
	local, tunnelTo, underlay := r.route("example.org.", true)
	if local || tunnelTo.IsValid() || !slices.Equal(underlay, []string{"192.168.1.1"}) {
		t.Fatalf("route: local %v, tunnel %v, underlay %v", local, tunnelTo, underlay)
	}
}

// TestQ534ParseConnected: the app gives the connected networks as a list of prefixes (LinkProperties); the core
// masks them and ignores what it can not parse.
func TestQ534ParseConnected(t *testing.T) {
	got := parseConnected(" 192.168.1.23/24, bad,fd00::5/64,,10.0.0.1")
	want := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}
