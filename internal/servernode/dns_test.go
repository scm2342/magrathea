package servernode

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/zone"
)

// TestNodeDNSFile (plan 26, question 118): the dns.json of the node: its zone view on its overlay addresses; off
// with -dns=false or without a zone.
func TestNodeDNSFile(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("home", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: "nod_1", Groups: []string{pki.GroupMember}, PublicKey: pub,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.1/16")}, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	b := &apiv1.ConfigBundle{Dns: &apiv1.ZoneView{Zone: "home.internal", Records: []*apiv1.ZoneRecord{
		{Name: "db.home.internal", Type: "A", Value: "10.87.0.17", TtlS: 60},
		// S-457: a record that zone.CheckRecord refuses is left out; the others stay.
		{Name: strings.Repeat("a.", 125) + "home.internal", Type: "A", Value: "10.87.0.18", TtlS: 60}}}}
	f := nodeDNSFile(b, certPEM, "mg-server", false)
	if f.Mode != zone.ModeSplit || f.Dev != "mg-server" || len(f.Addresses) != 1 || f.Addresses[0] != "10.87.0.1" ||
		len(f.Records) != 1 || f.Records[0].Name != "db.home.internal" {
		t.Errorf("dns.json: %+v", f)
	}
	if _, err := zone.Parse(f.Marshal()); err != nil {
		t.Errorf("dns.json: %v", err)
	}
	if f := nodeDNSFile(b, certPEM, "mg-server", true); f.Mode != zone.ModeOff {
		t.Errorf("-dns=false: %+v", f)
	}
	if f := nodeDNSFile(&apiv1.ConfigBundle{}, certPEM, "mg-server", false); f.Mode != zone.ModeOff {
		t.Errorf("no zone: %+v", f)
	}
	// routing.json of the node (plan 27): its routes and its exit node, never a full tunnel.
	rf := nodeRoutingFile(&apiv1.ConfigBundle{ExitNode: true, GatewayRoutes: []*apiv1.GatewayRoute{{Name: "office",
		Cidrs: []string{"192.168.2.0/24"}}}}, certPEM, "mg-server")
	if !rf.Exit || rf.Dev != "mg-server" || len(rf.Routes) != 1 || rf.Routes[0].Name != "office" || rf.FullTunnel != nil ||
		len(rf.Overlay) != 1 || rf.Overlay[0] != "10.87.0.0/16" {
		t.Errorf("routing.json: %+v", rf)
	}
}
