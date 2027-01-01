// Package callertable is the table of the callers of a service with the identity of the caller (plan 64 §6,
// ADR-0095; plan 66 §4, ADR-0097) and the rule that the certificate of the tunnel limits an entry. It has no
// dependency on Nebula, so that the Android core can read the file of the generation without the proxy.
package callertable

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// The identity of the caller (plan 64 §6, ADR-0095; plan 66 §4, ADR-0097): the table of the callers of one service
// and the rule that the certificate of the tunnel limits the entry. The proxy of a service of a device and the proxy
// of a Kubernetes publication use the same code.

// Caller is one source of a service with the identity (ServiceCaller of the bundle).
type Caller struct {
	IP4      string   `json:"ip4,omitempty"`
	IP6      string   `json:"ip6,omitempty"`
	Kind     string   `json:"kind"`      // device or node
	CertName string   `json:"cert_name"` // the name of its certificate
	Name     string   `json:"name"`      // the device or node name (the label)
	Login    string   `json:"login,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Key      []byte   `json:"key"` // the Nebula public key
}

// IdentityTable is the input of the identity for the proxy of one service: the network, the name of the service and
// its callers (only its own rows, R-06). On the wire and in the file of the generation the rows are a list; in memory
// they also have an index by address (plan 77 §4.1).
type IdentityTable struct {
	Network string   `json:"network"` // the fingerprint of the network (hex)
	Service string   `json:"service"`
	Callers []Caller `json:"callers,omitempty"`
	// index is the row of each address (IPv4, and IPv6 after Unmap); -1: two or more rows have the address. TableOf
	// and UnmarshalJSON make it for the rows in indexed; a table whose Callers are not these rows (a literal of a
	// test, a changed list) gets a new index at each Lookup.
	index   map[netip.Addr]int
	indexed []Caller
}

// UnmarshalJSON reads a table and makes its index.
func (t *IdentityTable) UnmarshalJSON(b []byte) error {
	type plain IdentityTable // without the method
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*t = IdentityTable(p)
	t.makeIndex()
	return nil
}

// indexOf returns the row of each address of the rows: -1 for an address of two or more rows (plan 77 §4.1: two rows
// for one address give unknown). An address that does not parse is in no entry.
func indexOf(rows []Caller) map[netip.Addr]int {
	idx := make(map[netip.Addr]int, 2*len(rows))
	add := func(s string, i int) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		a = a.Unmap()
		if j, ok := idx[a]; ok && j != i {
			idx[a] = -1
		} else if !ok {
			idx[a] = i
		}
	}
	for i, c := range rows {
		add(c.IP4, i)
		add(c.IP6, i)
	}
	return idx
}

// makeIndex makes the index of the current rows. Only TableOf and UnmarshalJSON call it, before the table is shared.
func (t *IdentityTable) makeIndex() {
	t.index, t.indexed = indexOf(t.Callers), t.Callers
}

// row returns the row of the address (false: none, or two or more rows have it).
func (t *IdentityTable) row(remote netip.Addr) (Caller, bool) {
	idx := t.index
	if idx == nil || len(t.indexed) != len(t.Callers) ||
		(len(t.Callers) > 0 && &t.indexed[0] != &t.Callers[0]) {
		idx = indexOf(t.Callers)
	}
	i, ok := idx[remote.Unmap()]
	if !ok || i < 0 {
		return Caller{}, false
	}
	return t.Callers[i], true
}

// PeerCert is what the proxy knows of the certificate of the tunnel of a caller (nil: no tunnel or no certificate).
type PeerCert struct {
	Name   string
	Key    []byte
	Groups []string
	// The networks of the certificate (the overlay addresses with the prefix of the network) and its unsafe networks
	// (the routes of a gateway): the path of the certificate gives an identity only to a source address of a network
	// (plan 77 §4.1).
	Networks       []netip.Prefix
	UnsafeNetworks []netip.Prefix
}

// nameRE is the character set of a name of the state (plan 15: labels and dotted names, logins, groups) that goes to
// a backend (R-09); a value outside it makes the caller unknown.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,252}$`)

// TableOf returns the table of one service from the rows of its bundle (ServiceConfig.callers of a service of a
// device, K8sIdentityConfig.callers of a Kubernetes proxy).
func TableOf(network, service string, rows []*apiv1.ServiceCaller) *IdentityTable {
	t := &IdentityTable{Network: network, Service: service}
	for _, c := range rows {
		t.Callers = append(t.Callers, Caller{IP4: c.GetIp4(), IP6: c.GetIp6(), Kind: c.GetKind(),
			CertName: c.GetCertName(), Name: c.GetName(), Login: c.GetLogin(), Groups: c.GetGroups(),
			Key: c.GetNebulaPubkey()})
	}
	t.makeIndex()
	return t
}

// Lookup returns the identity of a caller from a remote overlay address (plan 64 §6): the entry of the table only
// when the certificate of the tunnel confirms it (the name, the key, the device name and u:<login> for a device, no
// login and a node ID as the name for a server node); the groups
// are the groups of the entry that the certificate also has. Else the kind unknown. The table can only remove
// rights.
func (t *IdentityTable) Lookup(remote netip.Addr, cert *PeerCert) *serviceid.Identity {
	id := &serviceid.Identity{V: serviceid.Version, Network: t.Network, Service: t.Service, Kind: serviceid.KindUnknown}
	if cert == nil {
		return id
	}
	c, ok := t.row(remote)
	if !ok {
		return id
	}
	if c.CertName == "" || cert.Name != c.CertName || len(c.Key) == 0 || !bytes.Equal(cert.Key, c.Key) {
		return id
	}
	// S-468 (SR-2026-12-22): the certificate decides the kind, the device name and the login; the table can not
	// make a caller another device, a device of a profile or a server node.
	var logins []string
	for _, g := range cert.Groups {
		if l, ok := strings.CutPrefix(g, "u:"); ok {
			logins = append(logins, l)
		}
	}
	switch {
	case len(logins) > 1:
		return id
	case c.Kind == serviceid.KindNode:
		// The certificate of a server node has the node ID as its name, and no u:<login>.
		if c.Login != "" || len(logins) != 0 || !ids.Valid(ids.Node, cert.Name) {
			return id
		}
	case c.Kind == serviceid.KindDevice:
		// The certificate of a device: <device>.<login>.<zone> with u:<login>, or <device>.<zone> without u:.
		login, prefix := "", c.Name+"."
		if len(logins) == 1 {
			login, prefix = logins[0], c.Name+"."+logins[0]+"."
		}
		// A device name is a label without a dot.
		if c.Name == "" || strings.Contains(c.Name, ".") || c.Login != login || ids.Valid(ids.Node, cert.Name) ||
			!strings.HasPrefix(cert.Name, prefix) {
			return id
		}
	default:
		return id
	}
	out := &serviceid.Identity{V: serviceid.Version, Network: t.Network, Service: t.Service, Kind: c.Kind}
	if c.Kind == serviceid.KindDevice {
		out.Device, out.Login = c.Name, c.Login
	} else {
		out.Node = c.Name
	}
	for _, g := range c.Groups {
		if slices.Contains(cert.Groups, g) && !slices.Contains(out.Groups, g) {
			out.Groups = append(out.Groups, g)
		}
	}
	slices.Sort(out.Groups)
	for _, s := range append([]string{out.Device, out.Node, out.Login}, out.Groups...) {
		if s != "" && !nameRE.MatchString(s) {
			return id
		}
	}
	if strings.ContainsAny(t.Network+t.Service, "\x00\n") {
		return id
	}
	return out
}

// SameIdentity reports whether two identities give the backend the same values (the close after a change, §6).
func SameIdentity(a, b *serviceid.Identity) bool {
	return a.Kind == b.Kind && a.Device == b.Device && a.Node == b.Node && a.Login == b.Login &&
		slices.Equal(a.Groups, b.Groups) && a.Network == b.Network && a.Service == b.Service
}
