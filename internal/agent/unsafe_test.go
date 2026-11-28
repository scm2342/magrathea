package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/pki"
)

// TestUnsafeMatch: the agent renews when the networks of its gateway routes differ from its certificate (plans/24).
func TestUnsafeMatch(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("test", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	issue := func(unsafe ...string) []byte {
		req := pki.HostCertRequest{Name: "gw", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16"), netip.MustParsePrefix("fd00::5/64")},
			Groups: []string{pki.GroupMember}, PublicKey: pub, Lifetime: time.Hour}
		for _, u := range unsafe {
			req.UnsafeNetworks = append(req.UnsafeNetworks, netip.MustParsePrefix(u))
		}
		c, err := ca.Issue(req, now)
		if err != nil {
			t.Fatal(err)
		}
		b, err := c.MarshalPEM()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bundle := func(cidrs ...[]string) *apiv1.ConfigBundle {
		b := &apiv1.ConfigBundle{}
		for _, c := range cidrs {
			b.GatewayRoutes = append(b.GatewayRoutes, &apiv1.GatewayRoute{Name: "r", Cidrs: c})
		}
		return b
	}
	for name, c := range map[string]struct {
		cert   []byte
		bundle *apiv1.ConfigBundle
		want   bool
	}{
		"no gateway":        {issue(), bundle(), true},
		"no bundle":         {issue(), nil, true},
		"new gateway":       {issue(), bundle([]string{"192.168.10.0/24"}), false},
		"same, other order": {issue("fd10::/64", "192.168.10.0/24"), bundle([]string{"192.168.10.0/24"}, []string{"fd10::/64"}), true},
		"route removed":     {issue("192.168.10.0/24"), bundle(), false},
		"route changed":     {issue("192.168.10.0/24"), bundle([]string{"192.168.11.0/24"}), false},
		"new exit node":     {issue(), &apiv1.ConfigBundle{ExitNode: true}, false},
		"exit node":         {issue("0.0.0.0/0", "::/0"), &apiv1.ConfigBundle{ExitNode: true}, true},
		"exit node removed": {issue("0.0.0.0/0", "::/0"), bundle(), false},
	} {
		if got := unsafeMatch(c.cert, c.bundle); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// TestGroupsMatch: the agent renews when the groups of the bundle differ from its certificate (plans/01).
func TestGroupsMatch(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("test", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: "laptop", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
		Groups: []string{pki.GroupMember, "u:alice"}, PublicKey: pub, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		groups []string
		want   bool
	}{
		"older server node": {nil, true},
		"same":              {[]string{pki.GroupMember, "u:alice"}, true},
		"new group":         {[]string{pki.GroupMember, "remote", "u:alice"}, false},
		"group removed":     {[]string{pki.GroupMember}, false},
	} {
		if got := groupsMatch(pemBytes, &apiv1.ConfigBundle{CertGroups: tc.groups}); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// fakeTunnels is a Nebula with tunnels; it records the closed ones.
type fakeTunnels struct {
	tunnels []nebulactl.Tunnel
	closed  []string
}

func (n *fakeTunnels) Reload() error                        { return nil }
func (n *fakeTunnels) Hostmap() ([]nebulactl.Tunnel, error) { return n.tunnels, nil }
func (n *fakeTunnels) CloseTunnel(addr string) error        { n.closed = append(n.closed, addr); return nil }

// TestCloseTunnelsAfterUnsafeChange (plan 31, VM test gateway-exit): after a renewal that changed the unsafe
// networks of a gateway or an exit node, the agent closes its tunnels to the devices: their Nebula keeps the old
// certificate of the tunnel and does not send to the new networks, and Nebula handshakes again only on incoming
// traffic. The tunnels to the server nodes stay.
func TestCloseTunnelsAfterUnsafeChange(t *testing.T) {
	neb := &fakeTunnels{tunnels: []nebulactl.Tunnel{
		{VpnAddrs: []string{"10.87.0.1", "fd00::1"}, LocalIndex: 1},
		{VpnAddrs: []string{"10.87.0.16", "fd00::10"}, LocalIndex: 2},
		{VpnAddrs: []string{"10.87.0.18"}, LocalIndex: 3},
	}}
	a := &Agent{nebula: neb, log: quiet}
	b := &apiv1.ConfigBundle{ServerNodes: []*apiv1.ServerNodeAddress{{NodeId: "nod_1", Ip4: "10.87.0.1"}}}
	if n := a.closeDeviceTunnels(b); n != 2 {
		t.Errorf("closed %d", n)
	}
	if strings.Join(neb.closed, " ") != "10.87.0.16 10.87.0.18" {
		t.Errorf("closed %v", neb.closed)
	}
}
