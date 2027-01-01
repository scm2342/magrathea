package statemodel

// The rows and the mode of the identity of the caller (plan 77 §4.3, ADR-0104 items 1, 3, 6, 7; question 660). In the
// mode certificate, the proxy takes the identity of a caller without a row from the certificate of the tunnel; the
// rows are only for the callers whose entitlement became smaller (identity_reductions), the server nodes, the
// unmanaged devices and the devices with unsafe networks. A row is the row of the table of today (ServiceCallers), or
// a row with only the addresses (the kind unknown). The rows are a function of the state only: each server node makes
// the same list.

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// The modes of the identity of the caller of a service in the state (plan 77 §3.1). The bundle has only the modes
// table and certificate: a strict service gets the table.
const (
	IdentityModeTable       = "table"
	IdentityModeCertificate = "certificate"
	IdentityModeStrict      = "strict"
)

// The reasons of the mode table (plan 77 §4.3).
const (
	ModeReasonGate       = "gate"       // not all server nodes have services/identity-cert
	ModeReasonWarmUp     = "warm-up"    // the time of the state is before the end of the warm-up
	ModeReasonCapability = "capability" // the host does not report device/service-identity-cert
)

// IdentityModeOf returns the mode of the identity of the caller of one service and the reason of the mode table (plan
// 77 §4.3): strict for a strict service; certificate only with the gate, after the end of the warm-up certFrom (the
// time of the state stateMs, never the clock of a node) and with the capability of the host; else table.
func IdentityModeOf(gate bool, certFrom, stateMs int64, capable, strict bool) (mode, reason string) {
	switch {
	case strict:
		return IdentityModeStrict, ""
	case !gate:
		return IdentityModeTable, ModeReasonGate
	case certFrom <= 0 || stateMs < certFrom:
		return IdentityModeTable, ModeReasonWarmUp
	case !capable:
		return IdentityModeTable, ModeReasonCapability
	}
	return IdentityModeCertificate, ""
}

// Reduction is a reduction of the state (identity_reductions): the subject and "" (the whole subject), a group name,
// or host:<n> (a host number that left the IP pool lease of a node).
type Reduction struct{ Subject, Group string }

// IdentityData is the data of the rows of all services of a network: one read for a configuration build or a review.
type IdentityData struct {
	Keys       CallerKeys
	Zone       string
	Prefix4    netip.Prefix
	Prefix6    netip.Prefix
	Reductions []Reduction              // sorted
	Unmanaged  map[string]bool          // the unmanaged devices
	Addrs      map[string][2]netip.Addr // the addresses of each device with a reduction (also a revoked one)
	Leases     []uint32                 // the host numbers of the IP pool leases of the nodes, sorted
}

// LoadIdentityData reads the data of the rows of the network (zone: its DNS zone). The builder compares no time: the
// state machine removes each reduction at its end.
func LoadIdentityData(ctx context.Context, q Querier, networkID, zone string) (*IdentityData, error) {
	d := &IdentityData{Zone: zone, Unmanaged: map[string]bool{}, Addrs: map[string][2]netip.Addr{}}
	var err error
	if d.Keys, err = LoadCallerKeys(ctx, q); err != nil {
		return nil, err
	}
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return nil, err
	}
	d.Prefix4, _ = netip.ParsePrefix(c4) // invalid: no address of a host number (the safe side: no_cert_hosts)
	d.Prefix6, _ = netip.ParsePrefix(c6)
	rows, err := q.QueryContext(ctx, `SELECT r.subject_id, r.group_name, d.ip4, d.ip6 FROM identity_reductions r
		LEFT JOIN devices d ON d.id = r.subject_id ORDER BY r.subject_id, r.group_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Reduction
		var ip4, ip6 *string
		if err := rows.Scan(&r.Subject, &r.Group, &ip4, &ip6); err != nil {
			return nil, err
		}
		d.Reductions = append(d.Reductions, r)
		if ip4 != nil && ip6 != nil {
			a4, _ := netip.ParseAddr(*ip4)
			a6, _ := netip.ParseAddr(*ip6)
			d.Addrs[r.Subject] = [2]netip.Addr{a4, a6}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	ids, err := queryColumn(ctx, q, `SELECT u.device_id FROM unmanaged_devices u JOIN devices d ON d.id = u.device_id
		WHERE d.network_id = ?`, networkID)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		d.Unmanaged[id] = true
	}
	hosts, err := queryColumn(ctx, q, `SELECT host_number FROM ip_leases WHERE network_id = ? ORDER BY host_number`,
		networkID)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		n, err := strconv.ParseUint(h, 10, 32)
		if err != nil {
			return nil, err
		}
		d.Leases = append(d.Leases, uint32(n))
	}
	return d, nil
}

// queryColumn returns the first column of the rows as text.
func queryColumn(ctx context.Context, q Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v any
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		switch x := v.(type) {
		case int64:
			out = append(out, strconv.FormatInt(x, 10))
		case string:
			out = append(out, x)
		case []byte:
			out = append(out, string(x))
		}
	}
	return out, rows.Err()
}

// audienceOf returns the groups of the audience of the service of hc: the group of each inbound rule without a CIDR,
// without u: and mg: (ServiceCallers).
func audienceOf(hc *policy.HostConfig) map[string]bool {
	audience := map[string]bool{}
	for _, r := range hc.Firewall.Inbound {
		if r.CIDR == "" && r.LocalCIDR == "" && r.Group != "" && !strings.HasPrefix(r.Group, "u:") &&
			!strings.HasPrefix(r.Group, "mg:") {
			audience[r.Group] = true
		}
	}
	return audience
}

// IdentityCertPath returns the path of the certificate of the service of hc (plan 77 §3.1): the zone, the audience,
// the group, the certificate name and any of each inbound rule without a CIDR (as policy.HostConfig.Admits), and
// only (the login of the audience own without the option). The caller adds no_cert_hosts.
func (d *IdentityData) IdentityCertPath(hc *policy.HostConfig, only string) *apiv1.IdentityCertPath {
	p := &apiv1.IdentityCertPath{Zone: d.Zone, OnlyLogin: only}
	if hc == nil {
		return p
	}
	for g := range audienceOf(hc) {
		p.Audience = append(p.Audience, g)
	}
	for _, r := range hc.Firewall.Inbound {
		if r.CIDR != "" || r.LocalCIDR != "" {
			continue
		}
		switch {
		case r.Host == "any":
			p.AdmitAny = true
		case r.Host != "":
			p.AdmitHosts = append(p.AdmitHosts, r.Host)
		case r.Group != "":
			p.AdmitGroups = append(p.AdmitGroups, r.Group)
		}
	}
	for _, l := range []*[]string{&p.Audience, &p.AdmitGroups, &p.AdmitHosts} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	return p
}

// IdentityRows returns the rows of the mode certificate of the service of hc (the host self; only: the login of the
// audience own without the option) and the path of the certificate with no_cert_hosts (plan 77 §4.3, ADR-0104 item
// 3). The rows: each subject with a reduction (a reduction of a group only when the group is in the audience), each
// server node, each unmanaged device and each device with an unsafe network (a gateway or an exit node: the path of
// the certificate refuses their sources). The row of a subject is the row of its address today: the row of the table
// of today of the current holder of the address, else a row with only the addresses (the kind unknown). The builder
// never skips a subject with a reduction, and never makes two rows for one address. A host number of a lease, or of
// a host:<n> reduction without a holder, goes into no_cert_hosts. When the builder can not find the addresses of a
// reduced subject, no_cert_hosts has each host number: no caller without a row gets an identity (the safe side).
func (d *IdentityData) IdentityRows(model *policy.Model, hc *policy.HostConfig, self, only string) (
	[]*apiv1.ServiceCaller, *apiv1.IdentityCertPath) {
	path := d.IdentityCertPath(hc, only)
	if hc == nil {
		path.NoCertHosts = []*apiv1.HostRange{{First: 0, Last: math.MaxUint32}}
		return nil, path
	}
	audience := audienceOf(hc)
	byAddr := map[netip.Addr]int{} // the index of the host in the model; -1: two or more hosts
	byID := map[string]int{}
	for i, p := range model.Hosts {
		byID[p.ID] = i
		for _, a := range []netip.Addr{p.IP4, p.IP6} {
			if !a.IsValid() {
				continue
			}
			if _, ok := byAddr[a.Unmap()]; ok {
				byAddr[a.Unmap()] = -1
			} else {
				byAddr[a.Unmap()] = i
			}
		}
	}
	need := map[int]bool{}           // the hosts of the model with a row
	var loose []netip.Addr           // the addresses without one holder (rows with only the address)
	noCert := slices.Clone(d.Leases) // the host numbers without an identity from a certificate
	closed := false
	// cover marks the row of each address: the row of its current holder, else (addrRows) a row with only the
	// address. It reports whether an address has no holder.
	cover := func(addrRows bool, addrs ...netip.Addr) (free bool) {
		for _, a := range addrs {
			if !a.IsValid() {
				continue
			}
			i, ok := byAddr[a.Unmap()]
			if ok && i >= 0 {
				need[i] = true
				continue
			}
			free = free || !ok
			if addrRows || ok { // two holders: a row with only the address
				loose = append(loose, a.Unmap())
			}
		}
		return free
	}
	for i, p := range model.Hosts {
		if p.Server || d.Unmanaged[p.ID] || (p.Device != "" && len(p.UnsafeNetworks) > 0) {
			need[i] = true
		}
	}
	for _, r := range d.Reductions {
		switch {
		case strings.HasPrefix(r.Subject, "dev_"):
			if r.Group != "" && !audience[r.Group] {
				continue // a group outside the audience: the path of the certificate does not give it
			}
			a, ok := d.Addrs[r.Subject]
			if i, inModel := byID[r.Subject]; inModel {
				a, ok = [2]netip.Addr{model.Hosts[i].IP4, model.Hosts[i].IP6}, true
			}
			if !ok || (!a[0].IsValid() && !a[1].IsValid()) {
				closed = true
				continue
			}
			cover(true, a[0], a[1])
		case strings.HasPrefix(r.Subject, LeasePrefix):
			h, ok := strings.CutPrefix(r.Group, HostReductionPrefix)
			n, err := strconv.ParseUint(h, 10, 32)
			if !ok || err != nil {
				closed = true // a reduction of the whole lease: the builder does not know its host numbers
				continue
			}
			a4, a6, err := HostAddrs(d.Prefix4, d.Prefix6, uint32(n))
			if err != nil || cover(false, a4, a6) { // no holder: no identity from a certificate
				noCert = append(noCert, uint32(n))
			}
		}
		// A reduction of a token has no row (plan 77 §4.3): its certificates come from the host numbers of a lease.
	}
	var rows []*apiv1.ServiceCaller
	for i, p := range model.Hosts {
		if !need[i] {
			continue
		}
		if c := d.Keys.callerRow(p, hc, audience, self, only); c != nil {
			rows = append(rows, c)
		} else {
			rows = append(rows, addrRow(p.IP4, p.IP6))
		}
	}
	for _, a := range loose {
		if a.Is4() {
			rows = append(rows, addrRow(a, netip.Addr{}))
		} else {
			rows = append(rows, addrRow(netip.Addr{}, a))
		}
	}
	rows = oneRowEach(rows)
	if closed {
		path.NoCertHosts = []*apiv1.HostRange{{First: 0, Last: math.MaxUint32}}
	} else {
		path.NoCertHosts = hostRanges(noCert)
	}
	return rows, path
}

// addrRow is a row with only the addresses: the proxy gives the kind unknown for it.
func addrRow(a4, a6 netip.Addr) *apiv1.ServiceCaller {
	c := &apiv1.ServiceCaller{}
	if a4.IsValid() {
		c.Ip4 = a4.String()
	}
	if a6.IsValid() {
		c.Ip6 = a6.String()
	}
	return c
}

// oneRowEach returns the rows without two rows for one address, sorted as ServiceCallers: a row whose address another
// row has becomes a row with only the addresses, once for each address (the safe side: the kind unknown).
func oneRowEach(rows []*apiv1.ServiceCaller) []*apiv1.ServiceCaller {
	count := map[netip.Addr]int{}
	addrs := func(c *apiv1.ServiceCaller) []netip.Addr {
		var out []netip.Addr
		for _, s := range []string{c.GetIp4(), c.GetIp6()} {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, a.Unmap())
			}
		}
		return out
	}
	for _, c := range rows {
		for _, a := range slices.Compact(addrs(c)) {
			count[a]++
		}
	}
	var out []*apiv1.ServiceCaller
	seen := map[netip.Addr]bool{}
	for _, c := range rows {
		clash := false
		for _, a := range addrs(c) {
			clash = clash || count[a] > 1
		}
		if !clash {
			out = append(out, c)
			continue
		}
		for _, a := range addrs(c) { // each address once, in a row of its own
			if !seen[a] {
				seen[a] = true
				if a.Is4() {
					out = append(out, addrRow(a, netip.Addr{}))
				} else {
					out = append(out, addrRow(netip.Addr{}, a))
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b *apiv1.ServiceCaller) int {
		if c := strings.Compare(a.GetIp4(), b.GetIp4()); c != 0 {
			return c
		}
		return strings.Compare(a.GetIp6(), b.GetIp6())
	})
	return out
}

// hostRanges returns the host numbers as sorted ranges that do not overlap.
func hostRanges(hosts []uint32) []*apiv1.HostRange {
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	var out []*apiv1.HostRange
	for _, h := range hosts {
		if l := len(out); l > 0 && out[l-1].Last+1 == h {
			out[l-1].Last = h
			continue
		}
		out = append(out, &apiv1.HostRange{First: h, Last: h})
	}
	return out
}
