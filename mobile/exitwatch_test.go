package mobile

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"go.yaml.in/yaml/v3"
)

// fakeTunnels is the tunnel to the exit node.
type fakeTunnels struct {
	up       bool
	connects []netip.Addr
}

func (f *fakeTunnels) Up(netip.Addr) bool   { return f.up }
func (f *fakeTunnels) Connect(a netip.Addr) { f.connects = append(f.connects, a) }

// count is the number of the starts since the last call.
func (f *fakeTunnels) count() int {
	n := len(f.connects)
	f.connects = nil
	return n
}

func writeJSON(t *testing.T, p string, v any) {
	t.Helper()
	writeFile(t, p, must(json.Marshal(v)))
}

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// exitCore is a core with a generation that uses the exit node eu-1 (the DNS through it) and an unsafe route, on a
// Wi-Fi inside the unsafe route.
func exitCore(t *testing.T) (*Core, *fakeTunnels, func(func(*gateway.FullTunnel))) {
	t.Helper()
	p := newFakePlatform(t)
	c := NewCore(t.TempDir(), p)
	cur := filepath.Join(c.dir, "current")
	if err := os.MkdirAll(cur, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cur, "host.crt"), testHostCert(t))
	writeFile(t, filepath.Join(cur, "nebula.yml"), []byte(`lighthouse:
  hosts: [10.87.0.1]
tun:
  unsafe_routes:
    - {route: 0.0.0.0/0, via: 10.87.0.9, install: false}
    - {route: "::/0", via: 10.87.0.9, install: false}
    - {route: 10.0.0.0/8, via: 10.87.0.5, metric: 100}
`))
	writeJSON(t, filepath.Join(cur, zone.FileName), &zone.File{Mode: zone.ModeFull, Zone: "home.internal",
		Addresses: []string{"10.87.0.16"}, Servers: []string{"9.9.9.9"}, ExitFull: true})
	write := func(edit func(*gateway.FullTunnel)) {
		ft := &gateway.FullTunnel{Exit: "eu-1", IP4: "10.87.0.9"}
		if edit != nil {
			edit(ft)
		}
		writeJSON(t, filepath.Join(cur, gateway.FileName), &gateway.File{Dev: "mg0", FullTunnel: ft})
	}
	write(nil)
	tun := &fakeTunnels{up: true}
	c.exitTunnels = tun
	c.connected = parseConnected("10.1.2.3/24")
	c.res.setUpstream([]string{"10.1.2.1"})
	c.refresh(false)
	return c, tun, write
}

// TestExitFallBack (question 623, plan 72): without a tunnel to the exit node and without a kill switch, the traffic
// and the names go directly after 30 seconds, and come back with the tunnel. A new TUN (all tunnels start again) does
// not count as a loss.
func TestExitFallBack(t *testing.T) {
	c, tun, write := exitCore(t)
	p := c.p.(*fakePlatform)
	ctx := context.Background()
	w := &exitWatch{}
	now := time.Now()
	step := func(d time.Duration) { now = now.Add(d); c.exitStep(ctx, w, now) }
	public := netip.MustParseAddr("198.51.100.7")
	check := func(what string, direct bool, changes int) {
		t.Helper()
		v, err := c.vpnSettings()
		if err != nil {
			t.Fatal(err)
		}
		if got := !v.inTunnel(public) && !v.inTunnel(netip.MustParseAddr("2001:db8::1")); got != direct {
			t.Errorf("%s: direct %v, routes %v", what, got, v.Routes)
		}
		// The unsafe route and the overlay stay in the tunnel in both cases; the Wi-Fi inside the route stays local.
		if !v.inTunnel(netip.MustParseAddr("10.87.0.5")) || v.inTunnel(netip.MustParseAddr("10.1.2.1")) {
			t.Errorf("%s: routes %v, excluded %v", what, v.Routes, v.Excluded)
		}
		if direct && !v.inTunnel(netip.MustParseAddr("10.9.9.9")) {
			t.Errorf("%s: the excluded networks of the full tunnel stay: %v", what, v.Excluded)
		}
		_, to, underlay := c.res.route("example.org", true)
		if direct && (to.IsValid() || !slices.Equal(underlay, []string{"10.1.2.1"})) ||
			!direct && to != netip.MustParseAddr("9.9.9.9") {
			t.Errorf("%s: the names go to %v %v", what, to, underlay)
		}
		if local, _, _ := c.res.route("nas.home.internal", true); !local {
			t.Errorf("%s: the zone is not local", what)
		}
		if got := c.exitFallBack(); (got == "eu-1") != direct {
			t.Errorf("%s: fall back %q", what, got)
		}
		if r := c.hostNetwork(); (r.Magrathea.FallBack == "eu-1") != direct || (r.Magrathea.Exit == "eu-1") == direct {
			t.Errorf("%s: the diagnosis data %+v", what, r.Magrathea)
		}
		if int(p.changed.Load()) != changes {
			t.Errorf("%s: %d new TUNs, want %d", what, p.changed.Load(), changes)
		}
	}
	step(0)
	check("the tunnel is up", false, 0)
	tun.up = false
	step(5 * time.Second)
	step(25 * time.Second)
	if tun.count() != 2 {
		t.Error("no new tunnel at each look")
	}
	check("at 25 s", false, 0)
	step(5 * time.Second)
	check("at 30 s", true, 1)
	tun.count()
	c.refresh(false) // the new TUN
	for range 12 {
		step(5 * time.Second)
	}
	if n := tun.count(); n != 2 {
		t.Errorf("%d starts of the tunnel in 60 s of the fallback, want 2", n)
	}
	check("the fallback stays", true, 1)

	tun.up = true
	step(5 * time.Second)
	check("the return", false, 2)
	// The new TUN starts all tunnels again: not a loss.
	c.refresh(false)
	tun.up = false
	step(5 * time.Second)
	step(20 * time.Second)
	tun.up = true
	step(5 * time.Second)
	check("after the restart", false, 2)

	// Another exit node: its own 30 seconds.
	tun.up = false
	step(5 * time.Second)
	step(30 * time.Second)
	check("the second fallback", true, 3)
	write(func(ft *gateway.FullTunnel) { ft.Exit = "us-1" })
	if v, err := c.vpnSettings(); err != nil || v.Exit != "us-1" || !v.inTunnel(public) {
		t.Fatalf("another exit node: %+v %v", v, err)
	}
	step(5 * time.Second)
	if got := c.exitFallBack(); got != "" {
		t.Errorf("another exit node: fall back %q", got)
	}
}

// TestExitFallBackBlocked: no fallback with the kill switch of the offer and with "Block connections without VPN" of
// Android; both also end a fallback. A stop of the core ends it too, and a step after the stop does nothing.
func TestExitFallBackBlocked(t *testing.T) {
	loss := func(c *Core, ctx context.Context) {
		w, now := &exitWatch{}, time.Now()
		c.exitStep(ctx, w, now)
		c.exitStep(ctx, w, now.Add(time.Hour))
	}
	ctx := context.Background()
	c, tun, write := exitCore(t)
	tun.up = false
	write(func(ft *gateway.FullTunnel) { ft.KillSwitch = true })
	loss(c, ctx)
	if c.exitFallBack() != "" || len(tun.connects) == 0 {
		t.Errorf("the kill switch: fall back %q, starts %d", c.exitFallBack(), len(tun.connects))
	}
	write(nil)
	c.vpnSwitches.Store(&apiv1.AndroidVpn{AlwaysOn: true, Lockdown: true})
	loss(c, ctx)
	if c.exitFallBack() != "" {
		t.Error("a fallback with Block connections without VPN")
	}
	c.vpnSwitches.Store(&apiv1.AndroidVpn{})
	loss(c, ctx)
	if c.exitFallBack() != "eu-1" {
		t.Fatal("no fallback")
	}
	write(func(ft *gateway.FullTunnel) { ft.KillSwitch = true })
	if v, err := c.vpnSettings(); err != nil || v.Exit != "eu-1" || !v.KillSwitch {
		t.Errorf("the kill switch during a fallback: %+v %v", v, err)
	}
	write(nil)
	c.Stop()
	if c.exitFallBack() != "" {
		t.Error("the fallback stays after the stop")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	loss(c, stopped)
	if c.exitFallBack() != "" {
		t.Error("a step after the stop makes a fallback")
	}
}

// TestTunnelToExitNode: Up and Connect of the core with two real Nebulas in this process (loopback, false TUNs): no
// tunnel before Connect, a tunnel after it, and none after the stop.
func TestTunnelToExitNode(t *testing.T) {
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
	start := func(name, addr string, port int, hosts map[string]any) *nebula.Control {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c, err := (&cert.TBSCertificate{Version: cert.Version2, Name: name, Curve: cert.Curve_CURVE25519,
			Networks:  []netip.Prefix{netip.MustParsePrefix(addr + "/16")},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), PublicKey: key.PublicKey().Bytes()}).Sign(ca,
			cert.Curve_CURVE25519, caKey)
		if err != nil {
			t.Fatal(err)
		}
		y := must(yaml.Marshal(map[string]any{
			"pki": map[string]any{"ca": string(must(ca.MarshalPEM())), "cert": string(must(c.MarshalPEM())),
				"key": string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, key.Bytes()))},
			"listen":          map[string]any{"host": "127.0.0.1", "port": port},
			"static_host_map": hosts,
			"firewall": map[string]any{"outbound": []any{map[string]any{"port": "any", "proto": "any", "host": "any"}},
				"inbound": []any{map[string]any{"port": "any", "proto": "any", "host": "any"}}},
		}))
		cfg := config.NewC(quiet)
		if err := cfg.LoadString(string(y)); err != nil {
			t.Fatal(err)
		}
		ctrl, err := nebula.Main(cfg, false, "test", quiet, func(_ *config.C, _ *slog.Logger, nets []netip.Prefix, _ int) (overlay.Device, error) {
			return &fakeDevice{nets: nets, closed: make(chan struct{})}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ctrl.Start(); err != nil {
			t.Fatal(err)
		}
		return ctrl
	}
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	_ = l.Close()
	exit := start("eu-1", "10.87.0.9", port, map[string]any{})
	defer exit.Stop()
	n := &inproc{ctrl: start("phone", "10.87.0.16", 0,
		map[string]any{"10.87.0.9": []string{fmt.Sprintf("127.0.0.1:%d", port)}})}
	defer n.stop()
	addr := netip.MustParseAddr("10.87.0.9")
	if n.Up(addr) {
		t.Fatal("a tunnel before Connect")
	}
	n.Connect(addr)
	for deadline := time.Now().Add(20 * time.Second); !n.Up(addr); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no tunnel after Connect")
		}
	}
	n.stop()
	if n.Up(addr) {
		t.Error("a tunnel after the stop")
	}
	n.Connect(addr) // no panic without Nebula
}
