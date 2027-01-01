package callertable

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

// certTable is a table in the mode certificate of the zone home.internal: the audience dev and ops, a rule of the
// group dev, and the epoch entry of ops (epoch 7); the host numbers 250 to 255 of a lease have no identity from a
// certificate.
func certTable(rows ...Caller) *IdentityTable {
	t := TableOf("ab12", "wiki", nil).WithCert(ModeCertificate, &apiv1.IdentityCertPath{Zone: "home.internal",
		Audience: []string{"dev", "ops"}, AdmitGroups: []string{"dev"},
		Epochs:      []*apiv1.EpochEntry{{Group: "ops", Epoch: 7}},
		NoCertHosts: []*apiv1.HostRange{{First: 250, Last: 255}}})
	t.Callers = rows
	return t
}

// laptopCert is the certificate of the laptop of alice (10.87.0.5, fd00::5) with the groups.
func laptopCert(groups ...string) *PeerCert {
	return &PeerCert{Name: "laptop.alice.home.internal", Key: testKey, Groups: groups,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16"), netip.MustParsePrefix("fd00::5/64")}}
}

// TestFromCert (plan 77 §4.1, ADR-0104 item 2): each refusal of the path of the certificate gives the kind unknown;
// the groups are the groups of the certificate ∩ the audience, without a group of an epoch entry that the
// certificate does not satisfy.
func TestFromCert(t *testing.T) {
	src := "10.87.0.5"
	good := laptopCert("mg:member", "u:alice", "dev", "ops", "mg:epoch-7", "other")
	with := func(f func(c *PeerCert)) *PeerCert {
		c := *laptopCert(good.Groups...)
		f(&c)
		return &c
	}
	groups := func(g ...string) func(c *PeerCert) { return func(c *PeerCert) { c.Groups = g } }
	name := func(n string) func(c *PeerCert) { return func(c *PeerCert) { c.Name = n } }
	cases := []struct {
		name   string
		table  func(t *IdentityTable)
		remote string
		cert   *PeerCert
		groups []string // nil with unknown
		unk    bool
	}{
		{name: "identity", cert: good, groups: []string{"dev", "ops"}},
		{name: "ipv6 source", remote: "fd00::5", cert: good, groups: []string{"dev", "ops"}},
		{name: "ipv4-mapped ipv6 source", remote: "::ffff:10.87.0.5", cert: good, groups: []string{"dev", "ops"}},
		{name: "no certificate", unk: true},
		{name: "no mg:member", cert: with(groups("u:alice", "dev")), unk: true},
		{name: "mg:service", cert: with(groups("mg:service", "u:alice", "dev")), unk: true},
		{name: "mg:member and mg:service", cert: with(groups("mg:member", "mg:service", "u:alice", "dev")), unk: true},
		{name: "a future mg: group", cert: with(groups("mg:member", "mg:future", "u:alice", "dev")), unk: true},
		{name: "mg:restricted", cert: with(groups("mg:member", "mg:restricted", "u:alice", "dev")), unk: true},
		{name: "two epoch groups", cert: with(groups("mg:member", "mg:epoch-7", "mg:epoch-8", "u:alice", "dev")),
			unk: true},
		{name: "an epoch group that is not a number", cert: with(groups("mg:member", "mg:epoch-x", "u:alice", "dev")),
			unk: true},
		{name: "an epoch group with a leading zero", cert: with(groups("mg:member", "mg:epoch-07", "u:alice", "dev")),
			unk: true},
		{name: "two u: groups", cert: with(groups("mg:member", "u:alice", "u:bob", "dev")), unk: true},
		{name: "u: without the login in the name", cert: with(groups("mg:member", "u:bob", "dev")), unk: true},
		{name: "an empty login", cert: with(func(c *PeerCert) {
			c.Name, c.Groups = "laptop..home.internal", []string{"mg:member", "u:", "dev"}
		}), unk: true},
		{name: "no u: for a name with a login", cert: with(groups("mg:member", "dev")), unk: true},
		{name: "another zone", cert: with(name("laptop.alice.other.internal")), unk: true},
		{name: "the zone as a part of a label", cert: with(name("laptop.alicehome.internal")), unk: true},
		{name: "a label with a dot", cert: with(name("a.laptop.alice.home.internal")), unk: true},
		{name: "an empty label", cert: with(name(".alice.home.internal")), unk: true},
		{name: "only the zone", cert: with(func(c *PeerCert) {
			c.Name, c.Groups = "home.internal", []string{"mg:member", "dev"}
		}), unk: true},
		{name: "a node ID as the name", cert: with(func(c *PeerCert) {
			c.Name, c.Groups = "nod_01JFR7Q2N1X8GZ5D3W6K9T4C2M", []string{"mg:member", "dev"}
		}), unk: true},
		{name: "a node ID as the label", cert: with(func(c *PeerCert) {
			c.Name, c.Groups = "nod_01JFR7Q2N1X8GZ5D3W6K9T4C2M.home.internal", []string{"mg:member", "dev"}
		}), unk: true},
		{name: "a label outside the character set", cert: with(name("Laptop.alice.home.internal")), unk: true},
		{name: "another source address", remote: "10.87.0.6", cert: good, unk: true},
		{name: "a source in an unsafe network", remote: "192.168.10.7", cert: with(func(c *PeerCert) {
			c.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
		}), unk: true},
		{name: "the own address in an unsafe network", cert: with(func(c *PeerCert) {
			c.UnsafeNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
		}), unk: true},
		{name: "a source in no_cert_hosts", remote: "10.87.0.251", cert: with(func(c *PeerCert) {
			c.Networks = []netip.Prefix{netip.MustParsePrefix("10.87.0.251/16")}
		}), unk: true},
		{name: "the ipv6 source in no_cert_hosts", remote: "fd00::fa", cert: with(func(c *PeerCert) {
			c.Networks = []netip.Prefix{netip.MustParsePrefix("fd00::fa/64")}
		}), unk: true},
		{name: "the first host after no_cert_hosts", remote: "10.87.1.0", cert: with(func(c *PeerCert) {
			c.Networks = []netip.Prefix{netip.MustParsePrefix("10.87.1.0/16")}
		}), groups: []string{"dev", "ops"}},
		{name: "no rule admits", cert: with(groups("mg:member", "u:alice", "ops", "mg:epoch-7")), unk: true},
		{name: "a rule of the certificate name", table: func(t *IdentityTable) {
			t.Cert.AdmitGroups, t.Cert.AdmitHosts = nil, []string{"laptop.alice.home.internal"}
		}, cert: good, groups: []string{"dev", "ops"}},
		{name: "a rule to any", table: func(t *IdentityTable) { t.Cert.AdmitGroups, t.Cert.AdmitAny = nil, true },
			cert: with(groups("mg:member", "u:alice")), groups: nil},
		{name: "a rule of u:alice", table: func(t *IdentityTable) { t.Cert.AdmitGroups = []string{"u:alice"} },
			cert: good, groups: []string{"dev", "ops"}},
		{name: "only_login", table: func(t *IdentityTable) { t.Cert.OnlyLogin = "alice" }, cert: good,
			groups: []string{"dev", "ops"}},
		{name: "only_login of another user", table: func(t *IdentityTable) { t.Cert.OnlyLogin = "bob" }, cert: good,
			unk: true},
		{name: "only_login and a device of a profile", table: func(t *IdentityTable) { t.Cert.OnlyLogin = "alice" },
			cert: with(func(c *PeerCert) { c.Name, c.Groups = "kiosk.home.internal", []string{"mg:member", "dev"} }),
			unk:  true},
		{name: "a device of a profile", cert: with(func(c *PeerCert) {
			c.Name, c.Groups = "kiosk.home.internal", []string{"mg:member", "dev"}
		}), groups: []string{"dev"}},
		{name: "an epoch below the entry", cert: with(groups("mg:member", "u:alice", "dev", "ops", "mg:epoch-6")),
			groups: []string{"dev"}},
		{name: "no epoch", cert: with(groups("mg:member", "u:alice", "dev", "ops")), groups: []string{"dev"}},
		{name: "an epoch above the entry", cert: with(groups("mg:member", "u:alice", "dev", "ops", "mg:epoch-9")),
			groups: []string{"dev", "ops"}},
		// Only the rule of the group of an epoch entry admits the certificate: without the epoch, the group is not
		// there, so no rule admits it (the table of today has no row for such a caller).
		{name: "the rule of an epoch group without the epoch", table: func(t *IdentityTable) {
			t.Cert.AdmitGroups = []string{"ops"}
		}, cert: with(groups("mg:member", "u:alice", "ops", "mg:epoch-6")), unk: true},
		{name: "the rule of an epoch group with the epoch", table: func(t *IdentityTable) {
			t.Cert.AdmitGroups = []string{"ops"}
		}, cert: with(groups("mg:member", "u:alice", "ops", "mg:epoch-7")), groups: []string{"ops"}},
		{name: "no zone in the configuration", table: func(t *IdentityTable) { t.Cert.Zone = "" }, cert: good,
			unk: true},
		{name: "no path of the certificate", table: func(t *IdentityTable) { t.Cert = nil }, cert: good, unk: true},
		{name: "the mode table", table: func(t *IdentityTable) { t.Mode = ModeTable }, cert: good, unk: true},
		{name: "no mode (an older server node)", table: func(t *IdentityTable) { t.Mode = "" }, cert: good, unk: true},
		{name: "a future mode", table: func(t *IdentityTable) { t.Mode = "other" }, cert: good, unk: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			table := certTable()
			if c.table != nil {
				c.table(table)
			}
			remote := src
			if c.remote != "" {
				remote = c.remote
			}
			id := table.Lookup(netip.MustParseAddr(remote), c.cert)
			if id.Network != "ab12" || id.Service != "wiki" || id.V != serviceid.Version {
				t.Fatalf("network/service/version: %+v", id)
			}
			if c.unk {
				if id.Kind != serviceid.KindUnknown || id.Device != "" || id.Login != "" || len(id.Groups) != 0 {
					t.Fatalf("got %+v, want the kind unknown", id)
				}
				return
			}
			login := "alice"
			dev := "laptop"
			if c.cert.Name == "kiosk.home.internal" {
				login, dev = "", "kiosk"
			}
			if id.Kind != serviceid.KindDevice || id.Device != dev || id.Login != login ||
				!slices.Equal(id.Groups, c.groups) {
				t.Fatalf("got %+v, want %s/%s %v", id, dev, login, c.groups)
			}
		})
	}
}

// TestRowBeforeCertificate (plan 77 §4.1, ADR-0104 item 1): in the mode certificate, a row for the source wins over
// the certificate (the rule of today: the row limits the groups, and the key must agree); a row with only the
// addresses gives unknown; two rows for one address give unknown.
func TestRowBeforeCertificate(t *testing.T) {
	cert := laptopCert("mg:member", "u:alice", "dev", "ops", "mg:epoch-7")
	remote := netip.MustParseAddr("10.87.0.5")
	row := Caller{IP4: "10.87.0.5", IP6: "fd00::5", Kind: "device", CertName: cert.Name, Name: "laptop",
		Login: "alice", Groups: []string{"dev"}, Key: testKey}
	if id := certTable(row).Lookup(remote, cert); id.Kind != "device" || !slices.Equal(id.Groups, []string{"dev"}) {
		t.Fatalf("a row with fewer groups: %+v", id)
	}
	other := row
	other.Key = []byte("another key of the device 012345")
	if id := certTable(other).Lookup(remote, cert); id.Kind != "unknown" {
		t.Fatalf("a row with another key: %+v", id)
	}
	if id := certTable(Caller{IP4: "10.87.0.5", IP6: "fd00::5"}).Lookup(remote, cert); id.Kind != "unknown" {
		t.Fatalf("a row with only the addresses: %+v", id)
	}
	if id := certTable(Caller{IP6: "fd00::5"}).Lookup(netip.MustParseAddr("fd00::5"), cert); id.Kind != "unknown" {
		t.Fatalf("a row with only the IPv6 address: %+v", id)
	}
	if id := certTable(Caller{IP4: "10.87.0.5"}, Caller{IP4: "10.87.0.5"}).Lookup(remote, cert); id.Kind != "unknown" {
		t.Fatalf("two rows for one address: %+v", id)
	}
	// A row of another address does not change the path of the certificate of this address.
	if id := certTable(Caller{IP4: "10.87.0.9"}).Lookup(remote, cert); id.Kind != "device" ||
		!slices.Equal(id.Groups, []string{"dev", "ops"}) {
		t.Fatalf("a row of another address: %+v", id)
	}
}

// oldTable is the table of the file identities.json as a reader of release 0.59 decodes it (its struct, without the
// mode and the path of the certificate).
type oldTable struct {
	Network string   `json:"network"`
	Service string   `json:"service"`
	Callers []Caller `json:"callers,omitempty"`
}

// TestOldReader (plan 77 §4.7, ADR-0104 item 6): a reader of 0.59 ignores the mode and the path of the certificate of
// a file of 0.60, and each caller without a row is unknown for it. The file keeps the rows as a list, and a reader of
// 0.60 reads the mode and the path again.
func TestOldReader(t *testing.T) {
	row := Caller{IP4: "10.87.0.9", Kind: "device", CertName: "kiosk.home.internal", Name: "kiosk", Key: testKey}
	raw, err := json.Marshal(map[string]*IdentityTable{"dsi_1": certTable(row)})
	if err != nil {
		t.Fatal(err)
	}
	var old map[string]oldTable
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	o := old["dsi_1"]
	if len(o.Callers) != 1 || o.Callers[0].Name != "kiosk" {
		t.Fatalf("the rows for a reader of 0.59: %+v", o)
	}
	// The reader of 0.59: the table with the rows only (Lookup of 0.59 is Lookup of the mode table).
	as59 := &IdentityTable{Network: o.Network, Service: o.Service, Callers: o.Callers}
	cert := laptopCert("mg:member", "u:alice", "dev")
	if id := as59.Lookup(netip.MustParseAddr("10.87.0.5"), cert); id.Kind != serviceid.KindUnknown {
		t.Fatalf("a reader of 0.59, a caller without a row: %+v", id)
	}
	var now map[string]*IdentityTable
	if err := json.Unmarshal(raw, &now); err != nil {
		t.Fatal(err)
	}
	if id := now["dsi_1"].Lookup(netip.MustParseAddr("10.87.0.5"), cert); id.Kind != serviceid.KindDevice {
		t.Fatalf("a reader of 0.60: %+v", id)
	}
	kiosk := &PeerCert{Name: "kiosk.home.internal", Key: testKey, Groups: []string{"mg:member"},
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.9/16")}}
	if id := now["dsi_1"].Lookup(netip.MustParseAddr("10.87.0.9"), kiosk); id.Device != "kiosk" {
		t.Fatalf("a reader of 0.60, the row: %+v", id)
	}
}

// TestHostNumber: the host number of an address in its network, the same in IPv4 and IPv6 (statemodel.HostAddrs).
func TestHostNumber(t *testing.T) {
	for p, want := range map[string]int64{
		"10.87.0.5/16": 5, "10.87.1.2/16": 258, "fd00::5/64": 5, "fd00::1:2/64": 0x10002, "fd00::1:0:0:5/64": -1,
		"10.87.0.5/32": 0, "fd00:0:0:0:ffff:ffff:ffff:ffff/48": -1,
	} {
		h, ok := hostNumber(netip.MustParsePrefix(p))
		if (want < 0) == ok || (ok && int64(h) != want) {
			t.Errorf("%s: %d %v, want %d", p, h, ok, want)
		}
	}
}
