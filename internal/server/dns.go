package server

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// autoTTL is the TTL of the automatic names (plans/21).
const autoTTL = 60

// zoneNames are the names of the overlay zone at one index: the automatic names of each host, and the admin
// records.
type zoneNames struct {
	zone  string
	auto  map[string][]*apiv1.ZoneRecord // by host ID: A and AAAA of its automatic name
	admin []*apiv1.ZoneRecord
	// names of the admin records (full names): they hide automatic names with the same name
	adminNames map[string]bool
	peers      map[string][]*apiv1.ZoneRecord // by peer ID: the names of the WireGuard peers (plan 58 §2)
}

// loadZoneNames reads the automatic names (devices: the name of the operational certificate; nodes:
// <node>.<zone>) and the admin records.
// maxSharedAddrs is the limit of the instances in the shared name of a workload class (plan 73 DR-11): 16 addresses
// of each family. A variable only for the tests.
var maxSharedAddrs = 16

func (s *Server) loadZoneNames(ctx context.Context, n *networkInfo, model *policy.Model) (*zoneNames, error) {
	z := &zoneNames{zone: n.zone, auto: map[string][]*apiv1.ZoneRecord{}, adminNames: map[string]bool{},
		peers: map[string][]*apiv1.ZoneRecord{}}
	addrs := map[string][2]string{}
	nodeName := map[string]string{}
	for _, q := range []string{`SELECT id, name, ip4, ip6 FROM nodes WHERE state = 'active'`,
		`SELECT id, '', ip4, ip6 FROM devices WHERE state = 'active'`} {
		rows, err := s.cfg.State.QueryContext(ctx, q)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, name, ip4, ip6 string
			if err := rows.Scan(&id, &name, &ip4, &ip6); err != nil {
				rows.Close()
				return nil, err
			}
			addrs[id] = [2]string{ip4, ip6}
			if name != "" {
				nodeName[id] = name
			}
		}
		rows.Close()
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT name, type, value, ttl_s FROM dns_records WHERE network_id = ?`, n.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := &apiv1.ZoneRecord{}
		if err := rows.Scan(&r.Name, &r.Type, &r.Value, &r.TtlS); err != nil {
			rows.Close()
			return nil, err
		}
		r.Name += "." + n.zone
		z.admin = append(z.admin, r)
		z.adminNames[r.Name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The names of the publications of Kubernetes Services (plan 56 §7): for their devices, as automatic names.
	k8sNames := map[string][]string{}
	krows, err := s.cfg.State.QueryContext(ctx, `SELECT x.device_id, n.name || '.' || ? FROM k8s_names n
		JOIN k8s_proxies x ON x.publication_id = n.publication_id AND x.replica = 0
		WHERE n.network_id = ? AND x.device_id IS NOT NULL ORDER BY n.name`, n.zone, n.id)
	if err != nil {
		return nil, err
	}
	for krows.Next() {
		var id, name string
		if err := krows.Scan(&id, &name); err != nil {
			krows.Close()
			return nil, err
		}
		k8sNames[id] = append(k8sNames[id], name)
	}
	krows.Close()
	if err := krows.Err(); err != nil {
		return nil, err
	}
	// The services of devices (plan 61 §6): the identities have their addresses in the model; the names of a service
	// directly in the zone have the addresses of all its identities.
	srows, err := s.cfg.State.QueryContext(ctx, `SELECT service_id, name || '.' || ? FROM service_names
		WHERE network_id = ? ORDER BY name`, n.zone, n.id)
	if err != nil {
		return nil, err
	}
	serviceNames := map[string][]string{}
	for srows.Next() {
		var id, name string
		if err := srows.Scan(&id, &name); err != nil {
			srows.Close()
			return nil, err
		}
		serviceNames[id] = append(serviceNames[id], name)
	}
	srows.Close()
	if err := srows.Err(); err != nil {
		return nil, err
	}
	// The shared name of a workload class (plan 73 §2): <class>.<zone> has the addresses of its instances, at most
	// maxSharedAddrs of each family: the instances with the newest operational certificate (DR-11; an instance that
	// does not renew goes out first).
	wrows, err := s.cfg.State.QueryContext(ctx, `SELECT i.device_id, w.name || '.' || ? FROM workload_instances i
		JOIN workload_classes w ON w.id = i.class_id WHERE w.network_id = ?
		ORDER BY w.id, coalesce((SELECT max(c.not_before_ms) FROM issued_certs c WHERE c.device_id = i.device_id
			AND c.kind = 'operational'), i.enrolled_ms) DESC, i.device_id`, n.zone, n.id)
	if err != nil {
		return nil, err
	}
	shared := map[string]int{}
	for wrows.Next() {
		var id, name string
		if err := wrows.Scan(&id, &name); err != nil {
			wrows.Close()
			return nil, err
		}
		if shared[name]++; shared[name] <= maxSharedAddrs {
			k8sNames[id] = append(k8sNames[id], name)
		}
	}
	wrows.Close()
	if err := wrows.Err(); err != nil {
		return nil, err
	}
	for _, h := range model.Hosts {
		if h.Service != "" {
			addrs[h.ID] = [2]string{h.IP4.String(), h.IP6.String()}
			k8sNames[h.ID] = serviceNames[h.Service]
		}
	}
	for _, h := range model.Hosts {
		if !h.Operational {
			continue
		}
		for _, name := range k8sNames[h.ID] {
			a, ok := addrs[h.ID]
			if !ok || z.adminNames[name] || name == h.CertName {
				continue
			}
			for i, typ := range []string{"A", "AAAA"} {
				if a[i] != "" {
					z.auto[h.ID] = append(z.auto[h.ID], &apiv1.ZoneRecord{Name: name, Type: typ, Value: a[i], TtlS: autoTTL})
				}
			}
		}
		name := h.CertName
		if h.Server {
			name = nodeName[h.ID] + "." + n.zone
		}
		a, ok := addrs[h.ID]
		if !ok || z.adminNames[name] {
			continue // no address yet, or hidden by an admin record
		}
		for i, typ := range []string{"A", "AAAA"} {
			if a[i] != "" {
				z.auto[h.ID] = append(z.auto[h.ID], &apiv1.ZoneRecord{Name: name, Type: typ, Value: a[i], TtlS: autoTTL})
			}
		}
	}
	// The WireGuard peers (plan 58 §2): <peer>.<login>.<zone> as a device of the owner.
	for _, p := range model.Peers {
		name := statemodel.CertName(p.Name, p.Login, n.zone)
		if z.adminNames[name] {
			continue
		}
		z.peers[p.ID] = []*apiv1.ZoneRecord{{Name: name, Type: "A", Value: p.IP4.String(), TtlS: autoTTL},
			{Name: name, Type: "AAAA", Value: p.IP6.String(), TtlS: autoTTL}}
	}
	return z, nil
}

// view returns the zone view of the host (plans/21, question 43): the own names, the names of the hosts that it
// can reach under the compiled policy, and all admin records. Sorted, so that the configuration hash is stable.
func (z *zoneNames) view(model *policy.Model, out *policy.Output, self policy.Host) *apiv1.ZoneView {
	v := &apiv1.ZoneView{Zone: z.zone}
	for _, h := range model.Hosts {
		if h.ID == self.ID || (self.Operational && out.Hosts[h.ID] != nil && out.Hosts[h.ID].Admits(self)) {
			v.Records = append(v.Records, z.auto[h.ID]...)
		}
	}
	// The peers that the host can reach: the bridge identity accepts the host for the address of the peer.
	bridgeHost := map[string]string{}
	for _, b := range model.Bridges {
		bridgeHost[b.Name] = b.HostID
	}
	for _, p := range model.Peers {
		if hc := out.Hosts[bridgeHost[p.Bridge]]; self.Operational && hc != nil && hc.AdmitsAt(self, p.IP4) {
			v.Records = append(v.Records, z.peers[p.ID]...)
		}
	}
	v.Records = withWildcards(sortRecords(append(v.Records, z.admin...)), self.Server || self.DNSWildcard)
	return v
}

// withWildcards removes the wildcard records for a host whose agent does not read them (plan 59 §4: an older agent
// refuses the whole zone view). A server node has the gate dns/wildcard.
func withWildcards(recs []*apiv1.ZoneRecord, ok bool) []*apiv1.ZoneRecord {
	if ok {
		return recs
	}
	return slices.DeleteFunc(recs, func(r *apiv1.ZoneRecord) bool { return strings.HasPrefix(r.GetName(), "*.") })
}

// peerView returns the records of the DNS view of a WireGuard peer (plan 58 §5): its own names, the names of the hosts
// that the outbound rules of the bridge identity let the peer reach, and all admin records. Sorted and without
// duplicates.
func (z *zoneNames) peerView(model *policy.Model, out *policy.Output, identity policy.Host, p policy.Peer,
	wildcards bool) []*apiv1.ZoneRecord {
	recs := slices.Clone(z.peers[p.ID])
	ic := out.Hosts[identity.ID]
	for _, h := range model.Hosts {
		if h.ID != identity.ID && ic != nil && ic.ReachesAt(h, p.IP4) {
			recs = append(recs, z.auto[h.ID]...)
		}
	}
	recs = append(recs, z.admin...)
	return withWildcards(sortRecords(recs), wildcards)
}

// withoutWildcard counts the active devices whose agent does not report the capability dns-wildcard (plan 59 §4),
// without the devices of the proxies of Kubernetes Services and the instances of workload classes: they do not resolve
// names.
func withoutWildcard(ctx context.Context, q querier) (uint32, error) {
	var n uint32
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM devices d LEFT JOIN device_postures p ON p.device_id = d.id
		WHERE d.state = 'active' AND d.id NOT IN (SELECT device_id FROM k8s_proxies WHERE device_id IS NOT NULL)
		AND d.id NOT IN (SELECT device_id FROM workload_instances)
		AND instr(char(10) || coalesce(p.features, '') || char(10), char(10) || ? || char(10)) = 0`,
		devfeature.DNSWildcard).Scan(&n)
	return n, err
}

// sortRecords sorts records by name, type and value and removes duplicates.
func sortRecords(recs []*apiv1.ZoneRecord) []*apiv1.ZoneRecord {
	slices.SortFunc(recs, func(a, b *apiv1.ZoneRecord) int {
		return cmp.Or(cmp.Compare(a.GetName(), b.GetName()), cmp.Compare(a.GetType(), b.GetType()),
			cmp.Compare(a.GetValue(), b.GetValue()))
	})
	return slices.CompactFunc(recs, func(a, b *apiv1.ZoneRecord) bool {
		return a.GetName() == b.GetName() && a.GetType() == b.GetType() && a.GetValue() == b.GetValue()
	})
}

// ListDNSRecords returns the admin records of the zone (plans/21). A record that hides an automatic name says so.
func (a *adminService) ListDNSRecords(ctx context.Context, _ *connect.Request[apiv1.ListDNSRecordsRequest]) (*connect.Response[apiv1.ListDNSRecordsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	// The automatic names, without the hiding by admin records.
	auto := map[string]bool{}
	for _, q := range []string{`SELECT name || '.' || ? FROM nodes WHERE state = 'active'`,
		`SELECT d.name || '.' || coalesce(u.login || '.', '') || ? FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id
			WHERE d.state = 'active'`} {
		names, err := column(ctx, s.cfg.State, q, n.zone)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			auto[name] = true
		}
	}
	resp := &apiv1.ListDNSRecordsResponse{Zone: n.zone}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name, type, value, ttl_s FROM dns_records WHERE network_id = ?
		ORDER BY name, type, value`, n.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	without, err := withoutWildcard(ctx, s.cfg.State)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := &apiv1.DNSRecord{}
		if err := rows.Scan(&r.Id, &r.Name, &r.Type, &r.Value, &r.TtlS); err != nil {
			return nil, err
		}
		if strings.HasPrefix(r.GetName(), "*.") {
			r.WithoutWildcard = without
		}
		if full := r.GetName() + "." + n.zone; auto[full] {
			r.Hides = full
		}
		resp.Records = append(resp.Records, r)
	}
	return connect.NewResponse(resp), rows.Err()
}
