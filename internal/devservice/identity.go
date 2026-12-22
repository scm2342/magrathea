package devservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// The identity of the caller (plan 64 §6, ADR-0095): the table of the callers of each service in the generation
// (IdentitiesFile, the mode of the generation), and the rule that the certificate of the tunnel limits the entry.

// IdentitiesFile is the table of the callers of the services in the generation.
const IdentitiesFile = "identities.json"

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
// its callers (only its own rows, R-06).
type IdentityTable struct {
	Network string   `json:"network"` // the fingerprint of the network (hex)
	Service string   `json:"service"`
	Callers []Caller `json:"callers,omitempty"`
}

// Identities is IdentitiesFile: the table of each identity ID.
type Identities map[string]*IdentityTable

// identityTables returns the tables of the services of the bundle (network: the fingerprint of the network).
func identityTables(b *apiv1.ConfigBundle, network string, ids map[string]bool) Identities {
	out := Identities{}
	for _, s := range b.GetServices() {
		if !ids[s.GetIdentityId()] {
			continue
		}
		t := &IdentityTable{Network: network, Service: s.GetName()}
		for _, c := range s.GetCallers() {
			t.Callers = append(t.Callers, Caller{IP4: c.GetIp4(), IP6: c.GetIp6(), Kind: c.GetKind(),
				CertName: c.GetCertName(), Name: c.GetName(), Login: c.GetLogin(), Groups: c.GetGroups(),
				Key: c.GetNebulaPubkey()})
		}
		out[s.GetIdentityId()] = t
	}
	return out
}

// ReadIdentities reads the table of the callers (none: empty).
func ReadIdentities(path string) (Identities, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Identities{}, nil
	} else if err != nil {
		return nil, err
	}
	out := Identities{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// PeerCert is what the proxy knows of the certificate of the tunnel of a caller (nil: no tunnel or no certificate).
type PeerCert struct {
	Name   string
	Key    []byte
	Groups []string
}

// nameRE is the character set of a name of the state (plan 15: labels and dotted names, logins, groups) that goes to
// a backend (R-09); a value outside it makes the caller unknown.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,252}$`)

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
	remote = remote.Unmap()
	i := slices.IndexFunc(t.Callers, func(c Caller) bool {
		return (c.IP4 != "" && c.IP4 == remote.String()) || (c.IP6 != "" && c.IP6 == remote.String())
	})
	if i < 0 {
		return id
	}
	c := t.Callers[i]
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
