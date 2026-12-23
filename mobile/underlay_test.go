package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
)

// The field finding of 2026-12-23 (plan 28): the default network callback of the app gave the LinkProperties of the
// own VPN, and the core used its addresses, routes, excluded routes and DNS servers as those of the underlay. The
// core now ignores a list that has an own overlay address or a DNS server of the VPN (defense in depth; the app
// requests a network that is not a VPN).

// ownVPN is the VPN of the phone of the owner: the overlay addresses and the full tunnel through an exit node.
const ownVPN = "10.23.42.32/24,fdf5:b9a9:1ccc::20/64,10.23.42.0/24,fdf5:b9a9:1ccc::/64," +
	"10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"

// underlayCore writes a generation with the overlay addresses of ownVPN, the lighthouse 10.23.42.1 and the mode
// split of the DNS, the unsafe routes of yml, and routing.json when routing is not empty.
func underlayCore(t *testing.T, unsafeRoutes, routing string) *Core {
	t.Helper()
	dir := t.TempDir()
	cur := filepath.Join(dir, "current")
	if err := os.MkdirAll(cur, 0o700); err != nil {
		t.Fatal(err)
	}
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
		Networks: []netip.Prefix{netip.MustParsePrefix("10.23.42.32/24"),
			netip.MustParsePrefix("fdf5:b9a9:1ccc::20/64")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), PublicKey: make([]byte, 32)}).Sign(ca,
		cert.Curve_CURVE25519, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"host.crt":    string(pemBytes),
		"nebula.yml":  "lighthouse:\n  hosts: [\"10.23.42.1\"]\ntun:\n  unsafe_routes:\n" + unsafeRoutes,
		zone.FileName: `{"mode":"split","zone":"home.internal","addresses":["10.23.42.32"]}`,
	}
	if routing != "" {
		files[gateway.FileName] = routing
	}
	for name, s := range files {
		if err := os.WriteFile(filepath.Join(cur, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &Core{dir: dir, res: newResolver(), log: slog.New(slog.DiscardHandler)}
}

// exitRoutes are the routes of the exit node grumbrecht; exitRouting is its full tunnel.
const (
	exitRoutes  = "    - route: 0.0.0.0/0\n      via: 10.23.42.2\n    - route: ::/0\n      via: 10.23.42.2\n"
	exitRouting = `{"dev":"nebula1","full_tunnel":{"exit":"grumbrecht","ip4":"10.23.42.2"}}`
)

// TestUnderlayOwnVPNNoOverlap: the networks of the own VPN (the addresses, the overlay routes, the excluded local
// networks of the full tunnel) give no overlap; the core keeps the networks of the real underlay.
func TestUnderlayOwnVPNNoOverlap(t *testing.T) {
	c := underlayCore(t, exitRoutes, exitRouting)
	c.SetUnderlayNetworks("172.20.10.2/28") // a hotspot: not in the overlay, inside a local network of the exit node
	c.SetUnderlayNetworks(ownVPN)
	r := c.hostNetwork()
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	if len(r.Overlaps) != 0 {
		t.Errorf("overlaps %v", r.Overlaps)
	}
	if !slices.Equal(r.Underlay.Networks, []string{"172.20.10.0/28"}) {
		t.Errorf("underlay networks %v (want the hotspot)", r.Underlay.Networks)
	}
}

// TestUnderlayOwnVPNNestedRoutes: without an exit node, the routes of the own VPN (an unsafe route inside another
// unsafe route) exclude nothing; before, 192.168.7.0/24 went out of the tunnel (question 534 took it as a connected
// network).
func TestUnderlayOwnVPNNestedRoutes(t *testing.T) {
	c := underlayCore(t, "    - route: 192.168.0.0/16\n      via: 10.23.42.5\n      metric: 100\n"+
		"    - route: 192.168.7.0/24\n      via: 10.23.42.6\n      metric: 100\n", "")
	c.SetUnderlayNetworks("10.23.42.32/24,fdf5:b9a9:1ccc::20/64,10.23.42.0/24,fdf5:b9a9:1ccc::/64," +
		"192.168.0.0/16,192.168.7.0/24")
	v, err := c.vpnSettings()
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Excluded) != 0 {
		t.Errorf("excluded %v", v.Excluded)
	}
	if !v.inTunnel(netip.MustParseAddr("192.168.7.1")) {
		t.Error("192.168.7.1 is not in the tunnel")
	}
}

// TestUnderlayWiFiSamePrefix: a real Wi-Fi with the prefix of the overlay, but with another address, still gives the
// warning (it is a real overlap).
func TestUnderlayWiFiSamePrefix(t *testing.T) {
	c := underlayCore(t, exitRoutes, exitRouting)
	c.SetUnderlayNetworks("10.23.42.77/24")
	r := c.hostNetwork()
	if len(r.Overlaps) == 0 || r.Overlaps[0].Network != "10.23.42.0/24" {
		t.Errorf("overlaps %v (want the overlap of 10.23.42.0/24)", r.Overlaps)
	}
}

// TestUnderlayDNSNotOwnVPN: the DNS servers of the VPN (the overlay addresses of the server nodes) do not become the
// upstream servers; the core keeps the servers of the real underlay.
func TestUnderlayDNSNotOwnVPN(t *testing.T) {
	c := underlayCore(t, exitRoutes, exitRouting)
	c.SetUnderlayDNS("192.168.178.1")
	c.SetUnderlayDNS("10.23.42.1")
	if got := c.res.upstreamServers(); !slices.Equal(got, []string{"192.168.178.1"}) {
		t.Errorf("upstream %v", got)
	}
}
