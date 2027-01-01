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
	"strconv"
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
	// Mode is the mode of the configuration (plan 77, ADR-0104 items 1, 6): ModeCertificate, or the table of today
	// (ModeTable, empty: a server node of an older release, or any other value). A reader of an older release ignores
	// Mode and Cert: each caller without a row is unknown for it.
	Mode string    `json:"mode,omitempty"`
	Cert *CertPath `json:"cert_path,omitempty"` // the data of the path of the certificate (only ModeCertificate)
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

// lookupIndex returns the index of the current rows.
func (t *IdentityTable) lookupIndex() map[netip.Addr]int {
	if t.index == nil || len(t.indexed) != len(t.Callers) ||
		(len(t.Callers) > 0 && &t.indexed[0] != &t.Callers[0]) {
		return indexOf(t.Callers)
	}
	return t.index
}

// row returns the row of the address (false: none, or two or more rows have it).
func (t *IdentityTable) row(remote netip.Addr) (Caller, bool) {
	i, ok := t.lookupIndex()[remote.Unmap()]
	if !ok || i < 0 {
		return Caller{}, false
	}
	return t.Callers[i], true
}

// hasRow reports whether one or more rows have the address.
func (t *IdentityTable) hasRow(remote netip.Addr) bool {
	_, ok := t.lookupIndex()[remote.Unmap()]
	return ok
}

// unknown is the kind unknown with the network and the service of the table.
func (t *IdentityTable) unknown() *serviceid.Identity {
	return &serviceid.Identity{V: serviceid.Version, Network: t.Network, Service: t.Service, Kind: serviceid.KindUnknown}
}

// The modes of a table (plan 77 §3.1).
const (
	ModeTable       = "table"
	ModeCertificate = "certificate"
)

// The system groups that the path of the certificate knows (ADR-0104 item 2; pki has the same values, with Nebula).
const (
	groupMember = "mg:member"
	systemGroup = "mg:"
	userGroup   = "u:"
	// EpochPrefix is the prefix of the group of an identity epoch, mg:epoch-<n> (plan 77 §4.4).
	EpochPrefix = "mg:epoch-"
)

// CertPath is the data of the path of the certificate of a service (IdentityCertPath of the bundle, plan 77 §3.1).
type CertPath struct {
	Zone        string      `json:"zone"`
	Audience    []string    `json:"audience,omitempty"`
	AdmitGroups []string    `json:"admit_groups,omitempty"`
	AdmitHosts  []string    `json:"admit_hosts,omitempty"`
	AdmitAny    bool        `json:"admit_any,omitempty"`
	OnlyLogin   string      `json:"only_login,omitempty"`
	Epochs      []Epoch     `json:"epochs,omitempty"`
	NoCertHosts []HostRange `json:"no_cert_hosts,omitempty"`
}

// Epoch is an entry of an identity epoch: the group only from a row, or from a certificate with mg:epoch-<m>,
// m >= Epoch (plan 77 §4.4).
type Epoch struct {
	Group string `json:"group"`
	Epoch uint64 `json:"epoch"`
}

// HostRange is a range of host numbers without an identity from a certificate (question 660).
type HostRange struct {
	First uint32 `json:"first"`
	Last  uint32 `json:"last"`
}

// WithCert sets the mode and the path of the certificate of the bundle (ServiceConfig.identity_mode and cert_path,
// K8sIdentityConfig.mode and cert_path) and returns t.
func (t *IdentityTable) WithCert(mode string, p *apiv1.IdentityCertPath) *IdentityTable {
	t.Mode = mode
	if p == nil {
		t.Cert = nil
		return t
	}
	c := &CertPath{Zone: p.GetZone(), Audience: p.GetAudience(), AdmitGroups: p.GetAdmitGroups(),
		AdmitHosts: p.GetAdmitHosts(), AdmitAny: p.GetAdmitAny(), OnlyLogin: p.GetOnlyLogin()}
	for _, e := range p.GetEpochs() {
		c.Epochs = append(c.Epochs, Epoch{Group: e.GetGroup(), Epoch: e.GetEpoch()})
	}
	for _, r := range p.GetNoCertHosts() {
		c.NoCertHosts = append(c.NoCertHosts, HostRange{First: r.GetFirst(), Last: r.GetLast()})
	}
	t.Cert = c
	return t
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

// Lookup returns the identity of a caller from a remote overlay address (plan 64 §6, plan 77 §4.1):
//   - a row for the address: the entry of the table only when the certificate of the tunnel confirms it (the name,
//     the key, the device name and u:<login> for a device, no login and a node ID as the name for a server node);
//     the groups are the groups of the entry that the certificate also has. The table can only remove rights;
//   - two or more rows for the address: the kind unknown;
//   - no row, in the mode certificate: FromCert;
//   - else the kind unknown.
func (t *IdentityTable) Lookup(remote netip.Addr, cert *PeerCert) *serviceid.Identity {
	id := t.unknown()
	if cert == nil {
		return id
	}
	c, ok := t.row(remote)
	if !ok {
		if t.hasRow(remote) { // two or more rows
			return id
		}
		if t.Mode == ModeCertificate {
			return t.FromCert(remote, cert)
		}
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
	return t.checked(out)
}

// checked returns out when each name of it is in the character set of the state (R-09), else the kind unknown.
func (t *IdentityTable) checked(out *serviceid.Identity) *serviceid.Identity {
	slices.Sort(out.Groups)
	for _, s := range append([]string{out.Device, out.Node, out.Login}, out.Groups...) {
		if s != "" && !nameRE.MatchString(s) {
			return t.unknown()
		}
	}
	if strings.ContainsAny(t.Network+t.Service, "\x00\n") {
		return t.unknown()
	}
	return out
}

// FromCert returns the identity of a caller without a row from the certificate of the tunnel (plan 77 §4.1, ADR-0104
// item 2). It gives the kind device only when all of these are true, else the kind unknown:
//   - the certificate has mg:member and no other mg: group except at most one mg:epoch-<n>;
//   - the name is exactly <label>.<login>.<zone> with exactly one u:<login>, or <label>.<zone> without u:, with the
//     zone of the configuration; the label has no dot and is not a node ID;
//   - the source address is the address of a network of the certificate, not in an unsafe network of it, and its host
//     number is not in no_cert_hosts;
//   - a rule of the service admits the certificate (a group, the certificate name, or any);
//   - with only_login, the login is that login.
//
// The groups are the groups of the certificate that are in the audience, without each group of an epoch entry that
// the certificate does not satisfy. FromCert never compares a time and does not compare the key (question 647).
func (t *IdentityTable) FromCert(remote netip.Addr, cert *PeerCert) *serviceid.Identity {
	id := t.unknown()
	p := t.Cert
	if cert == nil || p == nil || p.Zone == "" {
		return id
	}
	member, epochs := 0, 0
	var epoch uint64
	var logins []string
	for _, g := range cert.Groups {
		switch {
		case g == groupMember:
			member++
		case strings.HasPrefix(g, EpochPrefix):
			n, ok := epochOf(g)
			if !ok {
				return id
			}
			epochs++
			epoch = n
		case strings.HasPrefix(g, systemGroup):
			return id // another mg: group: a kind that is not a caller, or a future kind
		case strings.HasPrefix(g, userGroup):
			logins = append(logins, strings.TrimPrefix(g, userGroup))
		}
	}
	if member == 0 || epochs > 1 || len(logins) > 1 {
		return id
	}
	// The name: <label>.<login>.<zone> or <label>.<zone>.
	rest, ok := strings.CutSuffix(cert.Name, "."+p.Zone)
	if !ok {
		return id
	}
	login := ""
	if len(logins) == 1 {
		login = logins[0]
		if login == "" {
			return id
		}
		if rest, ok = strings.CutSuffix(rest, "."+login); !ok {
			return id
		}
	}
	label := rest
	if label == "" || strings.Contains(label, ".") || ids.Valid(ids.Node, label) || ids.Valid(ids.Node, cert.Name) {
		return id
	}
	if !sourceOf(remote, cert, p.NoCertHosts) || !p.admits(cert, epochs == 1, epoch) ||
		(p.OnlyLogin != "" && login != p.OnlyLogin) {
		return id
	}
	out := &serviceid.Identity{V: serviceid.Version, Network: t.Network, Service: t.Service,
		Kind: serviceid.KindDevice, Device: label, Login: login}
	for _, g := range cert.Groups {
		if strings.HasPrefix(g, systemGroup) || strings.HasPrefix(g, userGroup) || !slices.Contains(p.Audience, g) ||
			slices.Contains(out.Groups, g) || !p.epochAllows(g, epochs == 1, epoch) {
			continue
		}
		out.Groups = append(out.Groups, g)
	}
	return t.checked(out)
}

// epochOf returns n of the group mg:epoch-<n> (only the canonical decimal form).
func epochOf(g string) (uint64, bool) {
	s := strings.TrimPrefix(g, EpochPrefix)
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, false
	}
	return n, true
}

// epochAllows reports whether the certificate (with the epoch m, when has) satisfies each epoch entry of the group g.
func (p *CertPath) epochAllows(g string, has bool, m uint64) bool {
	for _, e := range p.Epochs {
		if e.Group == g && (!has || m < e.Epoch) {
			return false
		}
	}
	return true
}

// admits reports whether a rule of the service admits the certificate: a group of it, its name, or any. A group of
// an epoch entry that the certificate (with the epoch m, when has) does not satisfy does not admit it: the certificate
// can be from an entitlement before the reduction of the group.
func (p *CertPath) admits(cert *PeerCert, has bool, m uint64) bool {
	if p.AdmitAny || slices.Contains(p.AdmitHosts, cert.Name) {
		return true
	}
	for _, g := range cert.Groups {
		if slices.Contains(p.AdmitGroups, g) && p.epochAllows(g, has, m) {
			return true
		}
	}
	return false
}

// sourceOf reports whether remote is the address of a network of the certificate, not in an unsafe network of it,
// and whether its host number in that network is not in one of the ranges.
func sourceOf(remote netip.Addr, cert *PeerCert, ranges []HostRange) bool {
	remote = remote.Unmap()
	if !remote.IsValid() {
		return false
	}
	for _, u := range cert.UnsafeNetworks {
		if u.Contains(remote) {
			return false
		}
	}
	for _, n := range cert.Networks {
		if n.Addr().Unmap() != remote {
			continue
		}
		h, ok := hostNumber(netip.PrefixFrom(remote, n.Bits()))
		if !ok {
			return false
		}
		for _, r := range ranges {
			if r.First <= h && h <= r.Last {
				return false
			}
		}
		return true
	}
	return false
}

// hostNumber returns the host number of the address of p in the network of p (the address minus the address of the
// network; the same number in IPv4 and IPv6, statemodel.HostAddrs). false: the number does not fit into 32 bits.
func hostNumber(p netip.Prefix) (uint32, bool) {
	if !p.IsValid() {
		return 0, false
	}
	a, base := p.Addr().As16(), p.Masked().Addr().As16()
	var d [16]byte
	borrow := 0
	for i := 15; i >= 0; i-- {
		v := int(a[i]) - int(base[i]) - borrow
		borrow = 0
		if v < 0 {
			v += 256
			borrow = 1
		}
		d[i] = byte(v)
	}
	for _, b := range d[:12] {
		if b != 0 {
			return 0, false
		}
	}
	return uint32(d[12])<<24 | uint32(d[13])<<16 | uint32(d[14])<<8 | uint32(d[15]), true
}

// SameIdentity reports whether two identities give the backend the same values (the close after a change, §6).
func SameIdentity(a, b *serviceid.Identity) bool {
	return a.Kind == b.Kind && a.Device == b.Device && a.Node == b.Node && a.Login == b.Login &&
		slices.Equal(a.Groups, b.Groups) && a.Network == b.Network && a.Service == b.Service
}
