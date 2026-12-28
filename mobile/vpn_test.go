package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/hostnet"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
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

// TestHostReport (question 535): the scope network of the phone has the settings of the VpnService (the routes, the
// excluded routes, the DNS servers), the connected networks and the DNS servers of the underlay with their path,
// the overlaps and the counters of the resolver.
func TestHostReport(t *testing.T) {
	v := h1()
	v.Addresses, v.DNS, v.Search = []string{"10.87.0.16/16"}, []string{"10.87.0.1"}, []string{"home.internal"}
	connected := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	v.excludeConnected(connected)
	f := &zone.File{Mode: zone.ModeSplit, Zone: "home.internal"}
	counts := map[string]dnsPathCount{"underlay": {Queries: 3, Failures: 1}}
	r := hostReport(v, f, connected, []string{"192.168.1.1", "192.168.7.1"}, counts)
	c := r.Magrathea
	if c == nil || !slices.Equal(c.Excluded, []string{"192.168.1.0/24"}) || len(c.Routes) != 2 ||
		c.Routes[0].Kind != hostnet.KindOverlay || c.Routes[1].Kind != hostnet.KindUnsafe ||
		c.DNS == nil || !slices.Equal(c.DNS.Servers, []string{"10.87.0.1"}) || c.DNS.Zone != "home.internal" {
		t.Fatalf("magrathea %+v", c)
	}
	if !slices.Equal(r.Underlay.Networks, []string{"192.168.1.0/24"}) ||
		!slices.Equal(r.Underlay.DNS, []hostnet.UnderlayDNS{{Server: "192.168.1.1"}, {Server: "192.168.7.1", Tunnel: true}}) {
		t.Fatalf("underlay %+v", r.Underlay)
	}
	if !slices.Equal(r.Overlaps, []hostnet.Overlap{{Route: "192.168.0.0/16", Network: "192.168.1.0/24",
		Path: hostnet.PathUnderlay}}) {
		t.Fatalf("overlaps %v", r.Overlaps)
	}
	if got, ok := r.Resolver.(map[string]dnsPathCount); !ok || got["underlay"].Failures != 1 {
		t.Fatalf("resolver %v", r.Resolver)
	}
	// The exit node: the default routes are of the kind exit, and the local networks of the full tunnel are excluded.
	v = h1()
	v.Routes = append(v.Routes, "0.0.0.0/0")
	v.unsafe = append(v.unsafe, netip.MustParsePrefix("0.0.0.0/0"))
	v.Exit = "exit1"
	r = hostReport(v, nil, connected, nil, nil)
	if r.Magrathea.Routes[2].Kind != hostnet.KindExit || r.Magrathea.Exit != "exit1" || r.Magrathea.DNS != nil {
		t.Fatalf("exit %+v", r.Magrathea)
	}
}

// TestS473ForcedRouteKeepsConnected (S-473, SR-2026-12-22): a route in the client setting routes.forced (in nebula.yml
// without the metric of the unsafe routes) gets no exclusion: the operator of a Wi-Fi can not take a part of it out
// of the tunnel with a connected network inside it (for example a DHCP /9 inside 10.0.0.0/8). A route without the
// setting keeps the rule of question 534.
func TestS473ForcedRouteKeepsConnected(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "current")
	if err := os.MkdirAll(cur, 0o700); err != nil {
		t.Fatal(err)
	}
	pemBytes := testHostCert(t)
	yml := fmt.Sprintf(`tun:
  unsafe_routes:
    - route: 10.0.0.0/8
      via: 10.87.0.5
    - route: 192.168.0.0/16
      via: 10.87.0.6
      metric: %d
`, generation.RouteMetric)
	for name, b := range map[string][]byte{"host.crt": pemBytes, "nebula.yml": []byte(yml)} {
		if err := os.WriteFile(filepath.Join(cur, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	core := &Core{dir: dir, connected: parseConnected("10.200.0.23/9,10.1.2.3/24,192.168.1.23/24")}
	v, err := core.vpnSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.Excluded, []string{"192.168.1.0/24"}) {
		t.Fatalf("excluded %v (want only the network inside the route that is not forced)", v.Excluded)
	}
	for addr, want := range map[string]bool{"10.200.3.4": true, "10.1.2.1": true, "192.168.1.1": false} {
		if got := v.inTunnel(netip.MustParseAddr(addr)); got != want {
			t.Errorf("inTunnel(%s) = %v", addr, got)
		}
	}
}

// testHostCert is a host certificate with the overlay address 10.87.0.16/16 (PEM).
func testHostCert(t *testing.T) []byte {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "test CA", IsCA: true, Curve: cert.Curve_CURVE25519,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), PublicKey: caPub}).Sign(nil, cert.Curve_CURVE25519, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "phone", Curve: cert.Curve_CURVE25519,
		Networks:  []netip.Prefix{netip.MustParsePrefix("10.87.0.16/16")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), PublicKey: make([]byte, 32)}).Sign(ca,
		cert.Curve_CURVE25519, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	return pemBytes
}
