package hostnet

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func prefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

const nebulaYML = `
tun:
  dev: mg0
  unsafe_routes:
    - route: 192.168.0.0/16
      via: 10.87.0.5
      metric: 30000
    - route: 172.16.0.0/12
      via: 10.87.0.5
    - route: 0.0.0.0/0
      via: 10.87.0.9
      install: false
`

// TestParse: the configuration of Magrathea on the host comes from the files of the generation: the overlay networks,
// the unsafe routes (installed with the metric, forced without it, the routes of the exit node not installed), the
// excluded networks of the full tunnel and the DNS of the zone.
func TestParse(t *testing.T) {
	routing := []byte(`{"dev":"mg0","full_tunnel":{"exit":"exit1","ip4":"10.87.0.9","excluded":["203.0.113.0/24"]}}`)
	dnsJSON := []byte(`{"mode":"full","zone":"home.internal","addresses":["10.87.0.16"],"servers":["9.9.9.9"],
		"search":["home.internal"]}`)
	c, err := Parse(prefixes("10.87.0.16/16"), []byte(nebulaYML), routing, dnsJSON)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Interface: "mg0",
		Addresses: []string{"10.87.0.16/16"},
		Routes: []Route{
			{Network: "10.87.0.0/16", Kind: KindOverlay, Installed: true},
			{Network: "192.168.0.0/16", Kind: KindUnsafe, Via: "10.87.0.5", Installed: true},
			{Network: "172.16.0.0/12", Kind: KindUnsafe, Via: "10.87.0.5", Installed: true, Forced: true},
			{Network: "0.0.0.0/0", Kind: KindExit, Via: "10.87.0.9"},
		},
		Excluded: []string{"203.0.113.0/24", "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"},
		Exit:     "exit1",
		DNS: &DNS{Mode: "full", Zone: "home.internal", Servers: []string{"10.87.0.16"}, Forward: []string{"9.9.9.9"},
			Search: []string{"home.internal"}},
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got  %+v\nwant %+v", c, want)
	}
	// Without routing.json and dns.json: no exit node, no DNS.
	c, err = Parse(prefixes("10.87.0.16/16"), []byte(nebulaYML), nil, nil)
	if err != nil || c.Exit != "" || c.DNS != nil || len(c.Excluded) != 0 {
		t.Fatalf("got %+v %v", c, err)
	}
}

// h1 is the network of the field finding of 2026-12-21 (question 534): the overlay and an unsafe route to the home
// LAN. Its own copy for each test.
func h1() *Config {
	return &Config{Routes: []Route{
		{Network: "10.87.0.0/16", Kind: KindOverlay, Installed: true},
		{Network: "192.168.0.0/16", Kind: KindUnsafe, Installed: true},
		{Network: "172.16.0.0/12", Kind: KindUnsafe, Installed: true},
		{Network: "10.99.0.0/16", Kind: KindUnsafe, Installed: true, Forced: true},
		{Network: "0.0.0.0/0", Kind: KindExit},
	}}
}

// TestOverlapsLinux (questions 534, 535): on Linux the longer prefix wins, and a local network that is equal to an
// unsafe route also wins (the metric of the route), unless routes.forced has the route.
func TestOverlapsLinux(t *testing.T) {
	tb := Table{Config: h1(), Connected: prefixes("192.168.1.0/24", "10.87.5.0/24", "172.16.0.0/12",
		"10.99.0.0/16", "10.0.0.0/8", "198.51.100.0/24"), Rules: RulesLinux}
	got := tb.Overlaps()
	want := []Overlap{
		{Route: "10.87.0.0/16", Network: "10.87.5.0/24", Path: PathUnderlay},
		{Route: "10.87.0.0/16", Network: "10.0.0.0/8", Path: PathTunnel},
		{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: PathUnderlay},
		{Route: "172.16.0.0/12", Network: "172.16.0.0/12", Path: PathUnderlay},
		{Route: "10.99.0.0/16", Network: "10.99.0.0/16", Path: PathTunnel},
		{Route: "10.99.0.0/16", Network: "10.0.0.0/8", Path: PathTunnel},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	for addr, in := range map[string]bool{"192.168.1.1": false, "192.168.2.1": true, "172.16.1.1": false,
		"10.99.1.1": true, "10.1.1.1": false, "8.8.8.8": false} {
		if got := tb.InTunnel(netip.MustParseAddr(addr)); got != in {
			t.Errorf("InTunnel(%s) = %v", addr, got)
		}
	}
}

// TestOverlapsOther: the BSDs and macOS install the route without a metric: an equal network is not clear.
func TestOverlapsOther(t *testing.T) {
	tb := Table{Config: h1(), Connected: prefixes("172.16.0.0/12", "192.168.1.0/24"), Rules: RulesOther}
	got := tb.Overlaps()
	want := []Overlap{
		{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: PathUnderlay},
		{Route: "172.16.0.0/12", Network: "172.16.0.0/12", Path: PathUnclear},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

// TestOverlapsAndroid: on Android the routes of the VpnService win over each connected network; only the excluded
// routes (question 534: a more specific connected network) stay on the underlay.
func TestOverlapsAndroid(t *testing.T) {
	c := h1()
	c.Excluded = []string{"192.168.1.0/24"}
	tb := Table{Config: c, Connected: prefixes("192.168.1.0/24", "10.87.5.0/24"), Rules: RulesAndroid}
	got := tb.Overlaps()
	want := []Overlap{
		{Route: "10.87.0.0/16", Network: "10.87.5.0/24", Path: PathTunnel},
		{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: PathUnderlay},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	if tb.InTunnel(netip.MustParseAddr("10.87.5.1")) != true || tb.InTunnel(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("InTunnel")
	}
}

// TestUnderlayDNS: each DNS server of the underlay with the path that the routes give it.
func TestUnderlayDNS(t *testing.T) {
	tb := Table{Config: h1(), Connected: prefixes("192.168.1.0/24"), Rules: RulesLinux}
	got := tb.UnderlayDNS([]string{"192.168.1.1", "192.168.7.1", "bad", "fe80::1%wlan0"})
	want := []UnderlayDNS{{Server: "192.168.1.1"}, {Server: "192.168.7.1", Tunnel: true}, {Server: "fe80::1%wlan0"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

// TestWarnings: the posture gets only the route of Magrathea and the path, not the local network (an address of the
// place of the device); at most MaxWarnings, without duplicates.
func TestWarnings(t *testing.T) {
	got := Warnings([]Overlap{
		{Route: "192.168.0.0/16", Network: "192.168.1.0/24", Path: PathUnderlay},
		{Route: "192.168.0.0/16", Network: "192.168.2.0/24", Path: PathUnderlay},
		{Route: "10.87.0.0/16", Network: "10.0.0.0/8", Path: PathTunnel},
	})
	want := []Warning{{Route: "192.168.0.0/16", Path: PathUnderlay}, {Route: "10.87.0.0/16", Path: PathTunnel}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	var many []Overlap
	for i := range 40 {
		many = append(many, Overlap{Route: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String(),
			Path: PathTunnel})
	}
	if n := len(Warnings(many)); n != MaxWarnings {
		t.Fatalf("%d warnings", n)
	}
}

// TestConnectedFromAddrs: the connected networks of the interfaces, without loopback, IPv6 link-local and the
// addresses of the overlay (the interface of Nebula).
func TestConnectedFromAddrs(t *testing.T) {
	got := connectedFrom([]netip.Prefix{
		netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("192.168.1.23/24"),
		netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("10.87.0.16/16"),
		netip.MustParsePrefix("2001:db8::5/64"), netip.MustParsePrefix("192.168.1.24/24"),
	}, prefixes("10.87.0.16/16"))
	want := prefixes("192.168.1.0/24", "2001:db8::/64")
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

// TestResolvConf: the DNS servers of a resolv.conf.
func TestResolvConf(t *testing.T) {
	got := parseResolvConf([]byte("# comment\nnameserver 192.168.1.1\nnameserver fe80::1%eth0\nsearch lan\nnameserver bad\n"))
	if !slices.Equal(got, []string{"192.168.1.1", "fe80::1%eth0"}) {
		t.Fatalf("got %v", got)
	}
}

// TestKnownOverlaps: the server node keeps only valid routes and known paths, without the network, at most 16.
func TestKnownOverlaps(t *testing.T) {
	in := []*apiv1.RouteOverlap{{Route: "192.168.0.0/16", Path: "underlay", Network: "192.168.1.0/24"},
		{Route: "bad", Path: "tunnel"}, {Route: "10.0.0.0/8", Path: "\x1b[31m"}, {Route: "10.0.0.1/8", Path: "tunnel"}}
	for range 20 {
		in = append(in, &apiv1.RouteOverlap{Route: "172.16.0.0/12", Path: "tunnel"})
	}
	got := KnownOverlaps(in)
	if len(got) != 16 || got[0].GetRoute() != "192.168.0.0/16" || got[0].GetNetwork() != "" ||
		got[1].GetRoute() != "172.16.0.0/12" {
		t.Fatalf("got %v", got)
	}
}
