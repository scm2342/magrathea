package agent

import (
	"net/netip"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
