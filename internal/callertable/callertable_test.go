package callertable

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestIdentityLookup checks the rule of plan 64 §6: the table gives an identity only when the certificate of the
// tunnel confirms it, and the table can only remove rights.
func TestIdentityLookup(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	const nodeID = "nod_01JFR7Q2N1X8GZ5D3W6K9T4C2M"
	table := &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{
		{IP4: "10.0.0.5", IP6: "fd00::5", Kind: "device", CertName: "laptop.alice.home.internal", Name: "laptop",
			Login: "alice", Groups: []string{"dev", "ops"}, Key: key},
		{IP4: "10.0.0.6", Kind: "node", CertName: nodeID, Name: "n1", Groups: []string{"servers"}, Key: key},
		{IP4: "10.0.0.7", Kind: "device", CertName: "kiosk.home.internal", Name: "kiosk", Key: key},
	}}
	good := &PeerCert{Name: "laptop.alice.home.internal", Key: key, Groups: []string{"u:alice", "dev", "ops", "x"}}
	cases := []struct {
		name   string
		remote string
		cert   *PeerCert
		kind   string
		groups []string
	}{
		{"confirmed", "10.0.0.5", good, "device", []string{"dev", "ops"}},
		{"confirmed v6", "fd00::5", good, "device", []string{"dev", "ops"}},
		{"mapped v4", "::ffff:10.0.0.5", good, "device", []string{"dev", "ops"}},
		{"no tunnel", "10.0.0.5", nil, "unknown", nil},
		{"not in table", "10.0.0.9", good, "unknown", nil},
		{"wrong name", "10.0.0.5", &PeerCert{Name: "other", Key: key, Groups: good.Groups}, "unknown", nil},
		{"wrong key", "10.0.0.5", &PeerCert{Name: good.Name, Key: []byte("x"), Groups: good.Groups}, "unknown", nil},
		{"no u:login", "10.0.0.5", &PeerCert{Name: good.Name, Key: key, Groups: []string{"dev", "ops"}}, "unknown", nil},
		// An old certificate without the group ops: the table does not add it.
		{"group removed", "10.0.0.5", &PeerCert{Name: good.Name, Key: key, Groups: []string{"u:alice", "dev"}},
			"device", []string{"dev"}},
		{"node", "10.0.0.6", &PeerCert{Name: nodeID, Key: key, Groups: []string{"mg:member", "servers"}}, "node", []string{"servers"}},
		{"profile device", "10.0.0.7", &PeerCert{Name: "kiosk.home.internal", Key: key}, "device", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := table.Lookup(netip.MustParseAddr(c.remote), c.cert)
			if id.Kind != c.kind || !slices.Equal(id.Groups, c.groups) {
				t.Fatalf("got kind %q groups %v, want %q %v", id.Kind, id.Groups, c.kind, c.groups)
			}
			if id.Network != "ab12" || id.Service != "wiki" || id.V != serviceid.Version {
				t.Fatalf("network/service/version: %+v", id)
			}
			if c.kind == "unknown" && (id.Device != "" || id.Login != "" || id.Node != "") {
				t.Fatalf("unknown with a name: %+v", id)
			}
		})
	}
	if id := table.Lookup(netip.MustParseAddr("10.0.0.5"), good); id.Device != "laptop" || id.Login != "alice" {
		t.Fatalf("device: %+v", id)
	}
	if id := table.Lookup(netip.MustParseAddr("10.0.0.6"), &PeerCert{Name: nodeID, Key: key}); id.Node != "n1" {
		t.Fatalf("node: %+v", id)
	}

	// A name outside the character set makes the caller unknown.
	bad := &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{
		{IP4: "10.0.0.5", Kind: "device", CertName: "Bad Name.z", Name: "Bad Name", Key: key}}}
	if id := bad.Lookup(netip.MustParseAddr("10.0.0.5"), &PeerCert{Name: "Bad Name.z", Key: key}); id.Kind != "unknown" {
		t.Fatalf("bad name: %+v", id)
	}
}

// TestIdentityLookupCertificate (S-468, SR-2026-12-22): one false server node gives the table. It has the correct
// certificate name and key of the laptop of alice, but another device name, no login, or the kind node. The
// certificate decides: each row gives the kind unknown.
func TestIdentityLookupCertificate(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	const nodeID = "nod_01JFR7Q2N1X8GZ5D3W6K9T4C2M"
	laptop := &PeerCert{Name: "laptop.alice.home.internal", Key: key, Groups: []string{"mg:member", "u:alice"}}
	kiosk := &PeerCert{Name: "kiosk.home.internal", Key: key, Groups: []string{"mg:member"}}
	node := &PeerCert{Name: nodeID, Key: key, Groups: []string{"mg:member"}}
	row := func(c Caller) *IdentityTable {
		c.IP4, c.Key = "10.0.0.5", key
		return &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{c}}
	}
	cases := []struct {
		name string
		row  Caller
		cert *PeerCert
	}{
		{"another device name", Caller{Kind: "device", CertName: laptop.Name, Name: "buildserver", Login: "alice"}, laptop},
		{"another device of the user", Caller{Kind: "device", CertName: laptop.Name, Name: "phone", Login: "alice"}, laptop},
		{"no login for u:alice", Caller{Kind: "device", CertName: laptop.Name, Name: "laptop"}, laptop},
		{"kind node for a device", Caller{Kind: "node", CertName: laptop.Name, Name: "lh1"}, laptop},
		{"kind node for a profile device", Caller{Kind: "node", CertName: kiosk.Name, Name: "lh1"}, kiosk},
		{"a login for a profile device", Caller{Kind: "device", CertName: kiosk.Name, Name: "kiosk", Login: "alice"},
			&PeerCert{Name: kiosk.Name, Key: key, Groups: []string{"mg:member", "u:alice"}}},
		{"kind device for a node", Caller{Kind: "device", CertName: nodeID, Name: "nod_01jfr7q2n1x8gz5d3w6k9t4c2m"}, node},
		{"a device name with the zone", Caller{Kind: "device", CertName: kiosk.Name, Name: "kiosk.home"}, kiosk},
		{"two logins", Caller{Kind: "device", CertName: laptop.Name, Name: "laptop", Login: "alice"},
			&PeerCert{Name: laptop.Name, Key: key, Groups: []string{"u:alice", "u:bob"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if id := row(c.row).Lookup(netip.MustParseAddr("10.0.0.5"), c.cert); id.Kind != serviceid.KindUnknown {
				t.Fatalf("got %+v, want the kind unknown", id)
			}
		})
	}
	// The correct rows still give the identity.
	if id := row(Caller{Kind: "device", CertName: laptop.Name, Name: "laptop", Login: "alice"}).
		Lookup(netip.MustParseAddr("10.0.0.5"), laptop); id.Device != "laptop" || id.Login != "alice" {
		t.Fatalf("laptop: %+v", id)
	}
	if id := row(Caller{Kind: "device", CertName: kiosk.Name, Name: "kiosk"}).
		Lookup(netip.MustParseAddr("10.0.0.5"), kiosk); id.Device != "kiosk" || id.Login != "" {
		t.Fatalf("kiosk: %+v", id)
	}
	if id := row(Caller{Kind: "node", CertName: nodeID, Name: "lh1"}).
		Lookup(netip.MustParseAddr("10.0.0.5"), node); id.Node != "lh1" {
		t.Fatalf("node: %+v", id)
	}
}

// TestSameIdentity checks the comparison of the close after a new generation: a renewal of the certificate with the
// same values keeps the connection, a change of a group ends it.
func TestSameIdentity(t *testing.T) {
	a := &serviceid.Identity{Kind: "device", Device: "laptop", Login: "alice", Groups: []string{"dev"}}
	b := *a
	if !SameIdentity(a, &b) {
		t.Fatal("same values differ")
	}
	b.Groups = []string{"dev", "ops"}
	if SameIdentity(a, &b) {
		t.Fatal("new group not seen")
	}
}

// TestIdentityLookupIndex (plan 77 §4.1, F10): the rows are in an index by address (IPv4 and IPv6 after Unmap). Two
// rows for one address give unknown, also when one of them would confirm the certificate. A table from JSON (the file
// of the generation, the input of the proxy) and a table without the index give the same result.
func TestIdentityLookupIndex(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	laptop := Caller{IP4: "10.0.0.5", IP6: "fd00::5", Kind: "device", CertName: "laptop.alice.home.internal",
		Name: "laptop", Login: "alice", Groups: []string{"dev"}, Key: key}
	cert := &PeerCert{Name: laptop.CertName, Key: key, Groups: []string{"mg:member", "u:alice", "dev"}}
	other := Caller{IP4: "10.0.0.9", IP6: "fd00::5", Kind: "device", CertName: "kiosk.home.internal", Name: "kiosk",
		Key: key}
	one := TableOf("ab12", "wiki", nil)
	one.Callers = []Caller{laptop}
	two := &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{laptop, other}}
	raw, err := json.Marshal(two)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON IdentityTable
	if err := json.Unmarshal(raw, &fromJSON); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		table  *IdentityTable
		remote string
		kind   string
	}{
		{"one row", one, "10.0.0.5", "device"},
		{"one row v6", one, "fd00::5", "device"},
		{"one row mapped", one, "::ffff:10.0.0.5", "device"},
		{"two rows for the v6 address", two, "fd00::5", "unknown"},
		{"two rows, the v4 address has one", two, "10.0.0.5", "device"},
		{"from JSON: two rows", &fromJSON, "fd00::5", "unknown"},
		{"from JSON: one row", &fromJSON, "10.0.0.5", "device"},
		{"an invalid address in no row", two, "10.0.0.6", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if id := c.table.Lookup(netip.MustParseAddr(c.remote), cert); id.Kind != c.kind {
				t.Fatalf("got %+v, want the kind %q", id, c.kind)
			}
		})
	}
	// A row with an address that does not parse is in no index entry.
	bad := &IdentityTable{Callers: []Caller{{IP4: "invalid IP", IP6: "", Kind: "device", CertName: laptop.CertName,
		Name: "laptop", Login: "alice", Key: key}}}
	if id := bad.Lookup(netip.Addr{}, cert); id.Kind != "unknown" {
		t.Fatalf("an invalid address: %+v", id)
	}
}
