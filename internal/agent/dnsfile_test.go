package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/zone"
)

// TestDNSFileBadRecord: a record of the zone view that zone.CheckRecord refuses (here a name of more than 253
// characters) is left out of dns.json; the other records stay, and the file is valid (S-457).
func TestDNSFileBadRecord(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("home", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(pki.HostCertRequest{Name: "laptop.alice.home.internal", Groups: []string{pki.GroupMember},
		PublicKey: pub, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.16/16")}, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	l := strings.Repeat("a", 63)
	long := l + "." + l + "." + l + "." + strings.Repeat("b", 58) + ".home.internal"
	b := &apiv1.ConfigBundle{Dns: &apiv1.ZoneView{Zone: "home.internal", Records: []*apiv1.ZoneRecord{
		{Name: long, Type: "A", Value: "10.87.0.20", TtlS: 60},
		{Name: "nas.home.internal", Type: "A", Value: "10.87.0.5", TtlS: 60}}}}
	a := New(Options{Dir: t.TempDir(), Log: quiet})
	a.state = &State{}
	f := a.dnsFile(b, certPEM)
	if len(f.Records) != 1 || f.Records[0].Name != "nas.home.internal" {
		t.Errorf("the records of dns.json: %+v", f.Records)
	}
	if _, err := zone.Parse(f.Marshal()); err != nil {
		t.Errorf("dns.json: %v", err)
	}
}
