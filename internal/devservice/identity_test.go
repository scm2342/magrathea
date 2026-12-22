package devservice

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestIdentityLookup checks the rule of plan 64 §6: the table gives an identity only when the certificate of the
// tunnel confirms it, and the table can only remove rights.
func TestIdentityLookup(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	table := &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{
		{IP4: "10.0.0.5", IP6: "fd00::5", Kind: "device", CertName: "laptop.alice.home.internal", Name: "laptop",
			Login: "alice", Groups: []string{"dev", "ops"}, Key: key},
		{IP4: "10.0.0.6", Kind: "node", CertName: "n1", Name: "n1", Groups: []string{"servers"}, Key: key},
		{IP4: "10.0.0.7", Kind: "device", CertName: "kiosk", Name: "kiosk", Key: key},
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
		{"node", "10.0.0.6", &PeerCert{Name: "n1", Key: key, Groups: []string{"servers"}}, "node", []string{"servers"}},
		{"profile device", "10.0.0.7", &PeerCert{Name: "kiosk", Key: key}, "device", nil},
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
	if id := table.Lookup(netip.MustParseAddr("10.0.0.6"), &PeerCert{Name: "n1", Key: key}); id.Node != "n1" {
		t.Fatalf("node: %+v", id)
	}

	// A name outside the character set makes the caller unknown.
	bad := &IdentityTable{Network: "ab12", Service: "wiki", Callers: []Caller{
		{IP4: "10.0.0.5", Kind: "device", CertName: "a", Name: "Bad Name", Key: key}}}
	if id := bad.Lookup(netip.MustParseAddr("10.0.0.5"), &PeerCert{Name: "a", Key: key}); id.Kind != "unknown" {
		t.Fatalf("bad name: %+v", id)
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
