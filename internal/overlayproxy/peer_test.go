package overlayproxy

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/pki"
)

// TestPeerOf (plan 77 §4.1): the proxy gives the path of the certificate the name, the key, the groups, the networks
// and the unsafe networks of the certificate of the tunnel.
func TestPeerOf(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("test", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	nets := []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16"), netip.MustParsePrefix("fd00::5/64")}
	unsafe := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
	c, err := ca.Issue(pki.HostCertRequest{Name: "gw.alice.home.internal", Networks: nets, UnsafeNetworks: unsafe,
		Groups: []string{pki.GroupMember, "u:alice"}, PublicKey: pub, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	p := peerOf(c)
	if p.Name != "gw.alice.home.internal" || !slices.Equal(p.Key, pub) ||
		!slices.Equal(p.Groups, []string{pki.GroupMember, "u:alice"}) || !slices.Equal(p.Networks, nets) ||
		!slices.Equal(p.UnsafeNetworks, unsafe) {
		t.Fatalf("the peer: %+v", p)
	}
	if peerOf(nil) != nil {
		t.Fatal("no certificate gives a peer")
	}
}
