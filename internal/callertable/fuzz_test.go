package callertable

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// FuzzFromCert (plan 77 §4.1, §6): for random certificates, sources and paths of the certificate, the result of the
// path of the certificate is unknown, or a device with only groups of the certificate and of the audience, the label
// and the login of the certificate name. Differential check: the result ⊆ the result of Lookup with the full row of
// the same subject (the row that the table of today has for the certificate).
func FuzzFromCert(f *testing.F) {
	f.Add("laptop.alice.home.internal", "mg:member,u:alice,dev,ops,mg:epoch-7", "10.87.0.5/16,fd00::5/64", "",
		"10.87.0.5", "home.internal", "dev,ops", "dev", "", false, "", "ops", uint64(7), uint32(250), uint32(255))
	f.Add("kiosk.home.internal", "mg:member,dev", "10.87.0.9/16", "192.168.0.0/16", "10.87.0.9", "home.internal",
		"dev", "", "kiosk.home.internal", false, "", "", uint64(0), uint32(0), uint32(0))
	f.Add("laptop.alice.home.internal", "mg:member,u:alice,ops", "fd00::5/64", "", "fd00::5", "home.internal",
		"ops", "", "", true, "alice", "ops", uint64(3), uint32(5), uint32(5))
	f.Add("x.y.z", "mg:member,u:y,mg:epoch-1,mg:epoch-2", "10.0.0.1/8", "0.0.0.0/0", "::ffff:10.0.0.1", "z", "a",
		"a", "", true, "y", "a", uint64(1), uint32(1), uint32(0))
	f.Fuzz(func(t *testing.T, name, groups, networks, unsafe, remote, zone, audience, admitGroups, admitHosts string,
		admitAny bool, onlyLogin, epochGroup string, epoch uint64, first, last uint32) {
		cert := &PeerCert{Name: name, Key: testKey, Groups: split(groups)}
		for _, n := range split(networks) {
			if p, err := netip.ParsePrefix(n); err == nil {
				cert.Networks = append(cert.Networks, p)
			}
		}
		for _, n := range split(unsafe) {
			if p, err := netip.ParsePrefix(n); err == nil {
				cert.UnsafeNetworks = append(cert.UnsafeNetworks, p)
			}
		}
		src, err := netip.ParseAddr(remote)
		if err != nil {
			return
		}
		aud := split(audience)
		slices.Sort(aud)
		table := &IdentityTable{Network: "ab12", Service: "wiki", Mode: ModeCertificate, Cert: &CertPath{Zone: zone,
			Audience: aud, AdmitGroups: split(admitGroups), AdmitHosts: split(admitHosts), AdmitAny: admitAny,
			OnlyLogin: onlyLogin, NoCertHosts: []HostRange{{First: first, Last: last}}}}
		if epochGroup != "" {
			table.Cert.Epochs = []Epoch{{Group: epochGroup, Epoch: epoch}}
		}
		id := table.Lookup(src, cert)
		if direct := table.FromCert(src, cert); !SameIdentity(id, direct) {
			t.Fatalf("Lookup without a row %+v != FromCert %+v", id, direct)
		}
		if id.Kind == serviceid.KindUnknown {
			if id.Device != "" || id.Login != "" || id.Node != "" || len(id.Groups) != 0 {
				t.Fatalf("unknown with values: %+v", id)
			}
			return
		}
		if id.Kind != serviceid.KindDevice || id.Node != "" || id.Device == "" {
			t.Fatalf("not a device: %+v", id)
		}
		if !slices.Contains(cert.Groups, "mg:member") {
			t.Fatalf("an identity without mg:member: %+v", id)
		}
		want := id.Device + "." + zone
		if id.Login != "" {
			want = id.Device + "." + id.Login + "." + zone
			if !slices.Contains(cert.Groups, "u:"+id.Login) {
				t.Fatalf("a login without u:<login>: %+v", id)
			}
		}
		if name != want || (onlyLogin != "" && id.Login != onlyLogin) {
			t.Fatalf("the name %q, the identity %+v", name, id)
		}
		for _, g := range id.Groups {
			if !slices.Contains(cert.Groups, g) || !slices.Contains(aud, g) {
				t.Fatalf("the group %q is not in the certificate and the audience: %+v", g, id)
			}
		}
		if !slices.ContainsFunc(cert.Networks, func(p netip.Prefix) bool { return p.Addr().Unmap() == src.Unmap() }) {
			t.Fatalf("a source that is not an address of the certificate: %s", src)
		}
		// The differential check: the full row of the subject in the table of today.
		row := Caller{Kind: serviceid.KindDevice, CertName: name, Name: id.Device, Login: id.Login, Key: testKey}
		if src.Unmap().Is4() {
			row.IP4 = src.Unmap().String()
		} else {
			row.IP6 = src.String()
		}
		for _, g := range cert.Groups {
			if slices.Contains(aud, g) && !strings.HasPrefix(g, "u:") && !strings.HasPrefix(g, "mg:") &&
				!slices.Contains(row.Groups, g) {
				row.Groups = append(row.Groups, g)
			}
		}
		old := (&IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{row}}).Lookup(src, cert)
		if old.Kind != id.Kind || old.Device != id.Device || old.Login != id.Login {
			t.Fatalf("the path of the certificate %+v, the full row %+v", id, old)
		}
		for _, g := range id.Groups {
			if !slices.Contains(old.Groups, g) {
				t.Fatalf("the group %q is not in the result of the full row %+v: %+v", g, old, id)
			}
		}
	})
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
